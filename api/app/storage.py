import asyncio
import logging
import os
import posixpath
import re
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import BinaryIO, List, Tuple
from urllib.parse import urlparse

import pyzipper
from minio import Minio

from app.config import Settings

STREAM_CHUNK = 1024 * 1024
logger = logging.getLogger("av.storage")
UPLOAD_ID_RE = re.compile(r"^upload_[0-9]+_[0-9a-f]{12}_[A-Za-z0-9._-]{1,100}$")


class ZipLimitError(Exception):
    """Archive exceeds configured safety limits or has unsafe contents."""


class UploadError(ValueError):
    """The client's multipart upload is invalid (bad id, missing part, ...)."""


@dataclass
class ZipEntry:
    name: str          # normalised, safe relative path
    size: int          # declared uncompressed size
    info: object       # the underlying ZipInfo


class ZipArchive:
    """A validated ZIP on disk. Hands out per-entry streams; never whole files."""

    def __init__(self, zf: pyzipper.AESZipFile, entries: List[ZipEntry], password: bytes):
        self._zf, self.entries, self._password = zf, entries, password

    def open(self, entry: ZipEntry) -> BinaryIO:
        return self._zf.open(entry.info, "r", pwd=self._password)

    def close(self):
        self._zf.close()


def is_valid_upload_id(upload_id: str) -> bool:
    return bool(UPLOAD_ID_RE.match(upload_id))


class MinioClient:
    def __init__(self):
        settings = Settings()
        self.settings = settings
        self.client = Minio(
            settings.minio_host,
            access_key=settings.minio_access_key,
            secret_key=settings.minio_secret_key,
            secure=False
        )
        self.bucket_name = "scans"
        self.external_endpoint = settings.minio_external_endpoint
        # Presigned URLs must be signed for the host the browser/client will
        # actually call, otherwise the SigV4 signature is invalid. A fixed
        # region avoids a network lookup when signing.
        ext = urlparse(self.external_endpoint or f"http://{settings.minio_host}")
        self.signing_client = Minio(
            ext.netloc,
            access_key=settings.minio_access_key,
            secret_key=settings.minio_secret_key,
            secure=(ext.scheme == "https"),
            region="us-east-1",
        )
        self._ensure_bucket_exists()
        os.makedirs(settings.work_dir, exist_ok=True)

    def _ensure_bucket_exists(self):
        if not self.client.bucket_exists(self.bucket_name):
            self.client.make_bucket(self.bucket_name)

    # ---- work directory --------------------------------------------------

    def new_work_file(self) -> Tuple[int, str]:
        """Create an empty temp file in the work dir. Returns (fd, path)."""
        return tempfile.mkstemp(dir=self.settings.work_dir, suffix=".zip")

    def cleanup_work_dir(self) -> int:
        """Remove leftovers of a previous run (single worker: nothing else uses them)."""
        removed = 0
        for name in os.listdir(self.settings.work_dir):
            try:
                os.unlink(os.path.join(self.settings.work_dir, name))
                removed += 1
            except OSError:
                pass
        return removed

    # ---- multipart upload --------------------------------------------------

    async def initiate_multipart_upload(self, filename: str) -> str:
        """Create a unique, safe upload id (the client's filename is sanitised)."""
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(filename))[:100] or "upload.zip"
        return f"upload_{int(time.time())}_{uuid.uuid4().hex[:12]}_{safe}"

    async def get_presigned_url(self, upload_id: str, part_number: int) -> str:
        """Get presigned PUT URL for a part, signed for the external endpoint"""
        return self.signing_client.presigned_put_object(
            self.bucket_name,
            f"{upload_id}/part_{part_number}",
            expires=timedelta(hours=1)
        )

    def assemble_upload(self, upload_id: str, part_numbers: List[int]) -> Tuple[str, int]:
        """Stream the uploaded parts into one temp file on disk (never in memory),
        archive the assembled ZIP in object storage, and delete the parts.

        Returns (path, size). The caller owns the temp file.
        """
        if not part_numbers:
            raise UploadError("No parts given")
        limit = self.settings.max_upload_bytes
        fd, path = self.new_work_file()
        size = 0
        try:
            with os.fdopen(fd, "wb") as out:
                for number in part_numbers:
                    try:
                        resp = self.client.get_object(self.bucket_name, f"{upload_id}/part_{number}")
                    except Exception as e:
                        if getattr(e, "code", None) in ("NoSuchKey", "NoSuchObject"):
                            raise UploadError(f"Part {number} was not uploaded")
                        raise
                    try:
                        for chunk in resp.stream(STREAM_CHUNK):
                            size += len(chunk)
                            if size > limit:
                                raise ZipLimitError(
                                    f"Upload exceeds the maximum size of {limit // 1024 // 1024} MB")
                            out.write(chunk)
                    finally:
                        resp.close()
                        resp.release_conn()

            with open(path, "rb") as assembled:      # streamed from disk
                self.client.put_object(self.bucket_name, f"final_{upload_id}", assembled, size)

            for number in part_numbers:
                try:
                    self.client.remove_object(self.bucket_name, f"{upload_id}/part_{number}")
                except Exception as e:
                    logger.warning("Could not remove upload part %s: %r", number, e)
            return path, size
        except BaseException:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise

    # ---- ZIP handling --------------------------------------------------

    def open_zip(self, path: str) -> ZipArchive:
        """Open a ZIP on disk and validate it from its headers alone.

        Enforces entry-count, per-file and total size limits (declared sizes bound
        what zipfile will ever return), rejects unsafe paths, and verifies the
        password on every entry by opening it (no data is decompressed).
        Raises ZipLimitError, BadZipFile or RuntimeError("Bad password...").
        """
        cfg = self.settings
        password = cfg.expected_zip_password.encode()
        zf = pyzipper.AESZipFile(path, "r")
        try:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if len(infos) > cfg.max_zip_entries:
                raise ZipLimitError(f"Archive has too many files (max {cfg.max_zip_entries})")
            if any(i.file_size > cfg.max_file_bytes for i in infos):
                raise ZipLimitError(
                    f"A file exceeds the maximum size of {cfg.max_file_bytes // 1024 // 1024} MB")
            if sum(i.file_size for i in infos) > cfg.max_extracted_bytes:
                raise ZipLimitError(
                    f"Archive expands beyond {cfg.max_extracted_bytes // 1024 // 1024} MB")

            entries = []
            for info in infos:
                name = posixpath.normpath(info.filename.replace("\\", "/"))
                if name.startswith(("/", "../")) or name == "..":
                    raise ZipLimitError(f"Unsafe path in archive: {info.filename!r}")
                zf.open(info, "r", pwd=password).close()     # raises on a wrong password
                entries.append(ZipEntry(name=name, size=info.file_size, info=info))
            return ZipArchive(zf, entries, password)
        except BaseException:
            zf.close()
            raise

    def store_stream(self, key: str, stream: BinaryIO, size: int):
        """Upload a stream of known size to object storage (read in parts, not all at once)."""
        self.client.put_object(self.bucket_name, key, stream, size)
