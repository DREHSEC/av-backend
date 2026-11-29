import asyncio
import logging
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import AsyncIterator, Awaitable, BinaryIO, Callable, List, Optional, Tuple, Union

import redis.asyncio as aioredis

from app.config import Settings
from app.errors import log_internal_error, scan_internal_error_message
from app.models import FileResult, ScanResult, ScanStatus

CHUNK_SIZE = 64 * 1024
logger = logging.getLogger("av.scanner")


@dataclass
class ScanItem:
    """One file to scan. `open` returns a fresh readable binary stream each call,
    so the content is streamed from disk/zip and never held in memory."""
    name: str
    size: int
    open: Callable[[], BinaryIO]


class ScanError(Exception):
    """clamd could not produce a verdict (error, size limit, timeout...).

    `public` is safe to show to API clients; str(e) is the internal detail (log only).
    """

    def __init__(self, public: str, detail: Optional[str] = None):
        super().__init__(detail or public)
        self.public = public


class Scanner:
    def __init__(self):
        settings = Settings()
        self.clamd_host = settings.clamd_host
        self.clamd_port = settings.clamd_port
        self.timeout = settings.clamd_timeout
        self.ttl = settings.scan_ttl_seconds
        self.redis = aioredis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            decode_responses=True,
        )
        self._sem = asyncio.Semaphore(settings.max_concurrent_scans)

    # ---- ClamAV -------------------------------------------------------

    async def ping(self) -> bool:
        """Check if ClamAV is responding"""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.clamd_host, self.clamd_port), 5
            )
            try:
                writer.write(b"zPING\0")
                await writer.drain()
                resp = await asyncio.wait_for(reader.readuntil(b"\0"), 5)
                return resp.rstrip(b"\0\n") == b"PONG"
            finally:
                writer.close()
        except Exception as e:
            logger.warning("Failed to ping ClamAV: %r", e)
            return False

    async def clamd_version(self) -> Optional[dict]:
        """Ask clamd for its version and signature database date."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.clamd_host, self.clamd_port), 5
            )
            try:
                writer.write(b"zVERSION\0")
                await writer.drain()
                raw = await asyncio.wait_for(reader.readuntil(b"\0"), 5)
            finally:
                writer.close()
            # e.g. "ClamAV 1.5.5/28192/Mon Nov 23 06:24:27 2026"
            version, db_version, db_date = raw.rstrip(b"\0\n").decode().split("/", 2)
            updated = parsedate_to_datetime(db_date + " +0000")
            age_hours = (datetime.now(timezone.utc) - updated).total_seconds() / 3600
            return {
                "clamd_version": version,
                "signature_version": int(db_version),
                "signatures_updated": updated.isoformat(),
                "signatures_age_hours": round(age_hours, 1),
            }
        except Exception as e:
            logger.warning("Failed to get ClamAV version: %r", e)
            return None

    async def scan_stream(self, source: Union[bytes, BinaryIO]) -> Tuple[bool, Optional[str]]:
        """Stream bytes or a binary file to clamd with INSTREAM. Returns (is_infected, threat).

        Raises ScanError when clamd gives no clean/infected verdict, so an
        unscannable file is never reported as clean or mislabelled as a threat.
        """
        async with self._sem:
            try:
                return await asyncio.wait_for(self._instream(source), self.timeout)
            except asyncio.TimeoutError:
                raise ScanError("Virus scanner timed out", "clamd timed out")
            except OSError as e:
                raise ScanError("Virus scanner unavailable", f"clamd connection failed: {e}")

    @staticmethod
    async def _chunks(source: Union[bytes, BinaryIO]) -> AsyncIterator[bytes]:
        if isinstance(source, (bytes, bytearray)):
            for i in range(0, len(source), CHUNK_SIZE):
                yield bytes(source[i:i + CHUNK_SIZE])
            return
        while True:
            chunk = await asyncio.to_thread(source.read, CHUNK_SIZE)  # blocking I/O off the loop
            if not chunk:
                return
            yield chunk

    async def _instream(self, source: Union[bytes, BinaryIO]) -> Tuple[bool, Optional[str]]:
        reader, writer = await asyncio.open_connection(self.clamd_host, self.clamd_port)
        try:
            try:
                writer.write(b"zINSTREAM\0")
                async for chunk in self._chunks(source):
                    writer.write(struct.pack("!I", len(chunk)) + chunk)
                    await writer.drain()
                writer.write(struct.pack("!I", 0))  # end of stream
                await writer.drain()
            except ConnectionError:
                pass  # clamd may reply and hang up early (e.g. size limit): read why below
            try:
                raw = await reader.readuntil(b"\0")
            except asyncio.IncompleteReadError as e:
                raw = e.partial  # clamd closed the socket without a terminator
            except ConnectionError as e:
                raise ScanError("Virus scanner unavailable", f"clamd connection failed: {e}")
        finally:
            writer.close()

        response = raw.rstrip(b"\0\n").decode(errors="replace").strip()
        if response.endswith("OK"):
            return False, None
        if response.endswith("FOUND"):
            threat = response.split(": ", 1)[-1][: -len(" FOUND")]
            return True, threat
        raise ScanError("Virus scanner could not process the file", response or "empty response from clamd")

    # ---- scan state (Redis) ------------------------------------------

    def _key(self, scan_id: str) -> str:
        return f"scan:{scan_id}"

    async def _save(self, result: ScanResult):
        await self.redis.set(self._key(result.scan_id), result.model_dump_json(), ex=self.ttl)

    async def create_scan(self, scan_id: str, total_files: int) -> ScanResult:
        """Register a scan as PENDING so it can be polled immediately."""
        result = ScanResult(
            scan_id=scan_id,
            status=ScanStatus.PENDING,
            results=[],
            started_at=datetime.now(),
            completed_at=None,
            total_files=total_files,
            infected_files=0,
        )
        await self._save(result)
        pipe = self.redis.pipeline()
        pipe.hincrby("stats", "total_scans", 1)
        pipe.hincrby("stats", "total_files_scanned", total_files)
        await pipe.execute()
        return result

    async def run_scan(
        self,
        scan_id: str,
        items: List[ScanItem],
        before_scan: Optional[Callable[[ScanItem], Awaitable[None]]] = None,
    ):
        """Scan all items of a registered scan, streaming each one. Never raises.

        before_scan(item) runs first for each item (used to archive it to storage);
        if it fails, the scan fails.
        """
        result = await self.get_scan_result(scan_id)
        if result is None:
            return
        try:
            result.status = ScanStatus.SCANNING
            await self._save(result)

            for item in items:
                if before_scan is not None:
                    await before_scan(item)
                stream = await asyncio.to_thread(item.open)
                try:
                    is_infected, threat = await self.scan_stream(stream)
                finally:
                    await asyncio.to_thread(stream.close)
                result.results.append(FileResult(
                    filename=item.name,
                    is_malicious=is_infected,
                    threat_name=threat,
                    scan_time=datetime.now(),
                ))
                if is_infected:
                    result.infected_files += 1
                await self._save(result)

            result.status = ScanStatus.COMPLETED
            outcome = "completed_scans"
        except ScanError as e:
            logger.error("Scan %s failed: %s", scan_id, e)
            result.status = ScanStatus.FAILED
            result.error = e.public
            outcome = "failed_scans"
        except Exception as e:
            ref = log_internal_error(f"Scan {scan_id} failed unexpectedly", e)
            result.status = ScanStatus.FAILED
            result.error = scan_internal_error_message(ref)
            outcome = "failed_scans"

        result.completed_at = datetime.now()
        await self._save(result)
        pipe = self.redis.pipeline()
        pipe.hincrby("stats", outcome, 1)
        pipe.hincrby("stats", "total_infections", result.infected_files)
        await pipe.execute()

    async def start_scan(
        self,
        scan_id: str,
        items: List[ScanItem],
        before_scan: Optional[Callable[[ScanItem], Awaitable[None]]] = None,
    ):
        """Register and run a scan to completion (synchronous variant)."""
        await self.create_scan(scan_id, len(items))
        await self.run_scan(scan_id, items, before_scan)

    async def recover_interrupted(self) -> int:
        """Mark scans left pending/scanning by a previous process as failed.

        Scans run as in-process background tasks (single worker), so at startup
        any unfinished scan was orphaned by a restart. Returns how many.
        """
        recovered = 0
        async for key in self.redis.scan_iter(match="scan:*"):
            raw = await self.redis.get(key)
            if not raw:
                continue
            result = ScanResult.model_validate_json(raw)
            if result.status in (ScanStatus.PENDING, ScanStatus.SCANNING):
                result.status = ScanStatus.FAILED
                result.error = "Interrupted by a service restart; please scan again"
                result.completed_at = datetime.now()
                await self._save(result)
                await self.redis.hincrby("stats", "failed_scans", 1)
                recovered += 1
        return recovered

    async def get_scan_result(self, scan_id: str) -> Optional[ScanResult]:
        raw = await self.redis.get(self._key(scan_id))
        return ScanResult.model_validate_json(raw) if raw else None

    async def get_statistics(self):
        stats = await self.redis.hgetall("stats")
        return {
            "total_scans": int(stats.get("total_scans", 0)),
            "completed_scans": int(stats.get("completed_scans", 0)),
            "failed_scans": int(stats.get("failed_scans", 0)),
            "total_files_scanned": int(stats.get("total_files_scanned", 0)),
            "total_infections": int(stats.get("total_infections", 0)),
            "clamd_status": await self.ping(),
            **(await self.clamd_version() or {}),
        }
