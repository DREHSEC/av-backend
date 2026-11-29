import asyncio
import logging
import os
import secrets
import uuid
import zipfile
from contextlib import asynccontextmanager
from functools import partial
from typing import List

import pyzipper
from fastapi import BackgroundTasks, Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader

from app.errors import internal_error_message, log_internal_error
from app.models import (
    MultipartInit,
    MultipartUploadURL,
    PartInfo,
    ScanResponse,
    ScanResult,
    ScanStatus,
    UploadComplete,
)
from app.ratelimit import RateLimiter, client_ip, is_scan_request
from app.scanner import ScanItem, Scanner
from app.storage import (
    MinioClient,
    UploadError,
    ZipArchive,
    ZipLimitError,
    is_valid_upload_id,
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("av.api")

api_key_header = APIKeyHeader(name="X-API-Key")
minio_client = MinioClient()
settings = minio_client.settings      # one shared Settings instance
scanner = Scanner()
limiter = RateLimiter(lambda: scanner.redis, settings)   # shares the scanner's Redis connection

COPY_CHUNK = 1024 * 1024


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Scans run as in-process tasks: anything unfinished now was orphaned by a restart.
    removed = await asyncio.to_thread(minio_client.cleanup_work_dir)
    try:
        recovered = await scanner.recover_interrupted()
    except Exception as e:  # Redis not ready: don't stop the API from starting
        logger.error("Could not recover interrupted scans: %r", e)
        recovered = 0
    logger.info("Startup: removed %s stale temp files, marked %s interrupted scans failed", removed, recovered)
    yield


app = FastAPI(
    title="Malware Scanner API",
    description="API for scanning files for malware using ClamAV",
    version="1.0.0",
    lifespan=lifespan,
)


def _rate_headers(decision) -> dict:
    return {
        "X-RateLimit-Limit": str(decision.limit),
        "X-RateLimit-Remaining": str(decision.remaining),
        "X-RateLimit-Reset": str(decision.retry_after),
    }


def _too_many(decision, what: str) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        content={"detail": f"Too many {what}; retry in {decision.retry_after} seconds"},
        headers={**_rate_headers(decision), "Retry-After": str(decision.retry_after)},
    )


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    """Per-client-IP limits: all requests, plus a tighter one on scan-creating requests."""
    if not settings.rate_limit_enabled:
        return await call_next(request)

    ip = client_ip(request, settings.rate_limit_trust_forwarded)
    try:
        decision = await limiter.hit("all", ip, settings.rate_limit_times)
        if decision.allowed and is_scan_request(request.method, request.url.path):
            decision = await limiter.hit("scan", ip, settings.rate_limit_scan_times)
    except Exception as e:      # Redis unavailable: don't take the API down with it
        logger.warning("Rate limiter unavailable, allowing request: %r", e)
        return await call_next(request)

    if not decision.allowed:
        return _too_many(decision, "requests")
    response = await call_next(request)
    response.headers.update(_rate_headers(decision))
    return response


async def verify_api_key(request: Request, api_key: str = Depends(api_key_header)):
    """Check the key (constant time). Repeated wrong keys from one IP get blocked."""
    ip = client_ip(request, settings.rate_limit_trust_forwarded)
    limit = settings.rate_limit_auth_failures
    if settings.rate_limit_enabled:
        try:
            state = await limiter.peek("authfail", ip, limit)
            if not state.allowed:
                raise HTTPException(
                    status_code=429,
                    detail=f"Too many failed authentication attempts; retry in {state.retry_after} seconds",
                    headers={"Retry-After": str(state.retry_after)},
                )
        except HTTPException:
            raise
        except Exception as e:
            logger.warning("Rate limiter unavailable, skipping auth-failure check: %r", e)

    if not secrets.compare_digest(api_key.encode(), settings.api_key.encode()):
        if settings.rate_limit_enabled:
            try:
                await limiter.hit("authfail", ip, limit)
            except Exception as e:
                logger.warning("Rate limiter unavailable, failure not counted: %r", e)
        raise HTTPException(
            status_code=403,
            detail="Invalid API key"
        )
    return api_key


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Last resort for errors outside the endpoint try-blocks: log, answer generically."""
    ref = log_internal_error(f"Unhandled error on {request.method} {request.url.path}", exc)
    return JSONResponse(status_code=500, content={"detail": internal_error_message(ref)})


# ---------------------------------------------------------------- helpers ---

def _unlink(path: str):
    try:
        os.unlink(path)
    except OSError:
        pass


def _internal_error(context: str, e: Exception) -> HTTPException:
    """500 with a generic message + reference; the real error is only logged."""
    return HTTPException(status_code=500, detail=internal_error_message(log_internal_error(context, e)))


def _http_error(e: Exception, context: str = "Request failed") -> HTTPException:
    """Map ZIP/upload failures to the right HTTP status. Anything unexpected becomes
    a generic 500: exception text is never sent to the client."""
    if isinstance(e, HTTPException):
        return e
    if isinstance(e, ZipLimitError):
        return HTTPException(status_code=413, detail=str(e))
    if isinstance(e, UploadError):
        return HTTPException(status_code=400, detail=str(e))
    if isinstance(e, (zipfile.BadZipFile, pyzipper.BadZipFile)):
        return HTTPException(status_code=400, detail="Invalid ZIP file format")
    if isinstance(e, RuntimeError) and str(e).startswith("Bad password for file"):   # zipfile/pyzipper wording
        return HTTPException(status_code=400, detail="Incorrect ZIP password")
    if isinstance(e, NotImplementedError):      # e.g. an unsupported compression method
        return HTTPException(status_code=400, detail="Unsupported ZIP compression or encryption method")
    return _internal_error(context, e)


async def _spool_upload(file: UploadFile, limit: int) -> str:
    """Copy an upload to a temp file in chunks (memory use is one chunk). Returns the path."""
    fd, path = await asyncio.to_thread(minio_client.new_work_file)
    size = 0
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = await file.read(COPY_CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise ZipLimitError(f"Upload exceeds the maximum size of {limit // 1024 // 1024} MB")
                await asyncio.to_thread(out.write, chunk)
        return path
    except BaseException:
        _unlink(path)
        raise


async def _scan_archive_job(scan_id: str, archive: ZipArchive, path: str):
    """Background task: archive each entry to object storage and scan it, streaming."""
    def store(item: ScanItem):
        with item.open() as stream:
            minio_client.store_stream(f"{scan_id}/{item.name}", stream, item.size)

    async def archive_item(item: ScanItem):
        await asyncio.to_thread(store, item)

    try:
        items = [ScanItem(e.name, e.size, partial(archive.open, e)) for e in archive.entries]
        await scanner.run_scan(scan_id, items, before_scan=archive_item)
    finally:
        archive.close()
        _unlink(path)


async def _start_archive_scan(path: str, background_tasks: BackgroundTasks) -> str:
    """Validate the ZIP at `path`, register the scan and scan in the background.

    Takes ownership of `path`: it is deleted when the scan finishes, or right
    away if the archive is rejected.
    """
    try:
        archive = await asyncio.to_thread(minio_client.open_zip, path)
    except BaseException:
        _unlink(path)
        raise
    try:
        scan_id = str(uuid.uuid4())
        await scanner.create_scan(scan_id, len(archive.entries))
    except BaseException:
        archive.close()
        _unlink(path)
        raise
    background_tasks.add_task(_scan_archive_job, scan_id, archive, path)
    return scan_id


# -------------------------------------------------------------- endpoints ---

@app.post("/scan", response_model=ScanResponse, dependencies=[Depends(verify_api_key)])
async def scan_files(background_tasks: BackgroundTasks, file: UploadFile = File(...)):
    """
    Upload an encrypted ZIP file for malware scanning
    """
    try:
        path = await _spool_upload(file, settings.max_upload_bytes)
        scan_id = await _start_archive_scan(path, background_tasks)
        return ScanResponse(scan_id=scan_id, status=ScanStatus.PENDING)
    except Exception as e:
        raise _http_error(e, "POST /scan failed")


@app.get("/scan/{scan_id}", response_model=ScanResult, dependencies=[Depends(verify_api_key)])
async def get_scan_result(scan_id: str):
    """
    Get the results of a scan by ID
    """
    try:
        result = await scanner.get_scan_result(scan_id)
        if not result:
            raise HTTPException(
                status_code=404,
                detail="Scan not found"
            )
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(f"Reading scan {scan_id}", e)


@app.get("/stats", dependencies=[Depends(verify_api_key)])
async def get_statistics():
    """
    Get scanning statistics
    """
    try:
        return await scanner.get_statistics()
    except Exception as e:
        raise _internal_error("Reading statistics", e)


@app.post("/scan/test")
async def test_scan(
    file: UploadFile = File(...),
    api_key: str = Depends(verify_api_key)
):
    """Test endpoint to scan a single file"""
    path = None
    try:
        path = await _spool_upload(file, settings.max_file_bytes)
        size = os.path.getsize(path)
        item = ScanItem(file.filename or "upload", size, lambda: open(path, "rb"))

        scan_id = str(uuid.uuid4())
        await scanner.start_scan(scan_id, [item])
        return await scanner.get_scan_result(scan_id)
    except Exception as e:
        raise _http_error(e, "POST /scan/test failed")
    finally:
        if path:
            _unlink(path)


@app.post("/upload/init", response_model=str)
async def init_upload(file_info: MultipartInit, api_key: str = Depends(verify_api_key)):
    """Initialize multipart upload"""
    if file_info.file_size > settings.max_upload_bytes:
        raise HTTPException(
            status_code=400,
            detail=f"File too large. Maximum size is {settings.max_upload_bytes // 1024 // 1024}MB"
        )

    if not file_info.filename.lower().endswith('.zip'):
        raise HTTPException(
            status_code=400,
            detail="Only ZIP files are allowed"
        )

    return await minio_client.initiate_multipart_upload(file_info.filename)


@app.get("/upload/{upload_id}/part/{part_number}")
async def get_upload_url(
    upload_id: str,
    part_number: int,
    api_key: str = Depends(verify_api_key)
) -> MultipartUploadURL:
    """Get presigned URL for part upload"""
    if not is_valid_upload_id(upload_id):
        raise HTTPException(status_code=400, detail="Invalid upload id")
    if not 1 <= part_number <= 10000:
        raise HTTPException(status_code=400, detail="part_number must be between 1 and 10000")
    url = await minio_client.get_presigned_url(upload_id, part_number)
    return MultipartUploadURL(
        upload_id=upload_id,
        part_number=part_number,
        url=url
    )


@app.post("/upload/{upload_id}/complete")
async def complete_upload(
    upload_id: str,
    parts: List[PartInfo],
    background_tasks: BackgroundTasks,
    api_key: str = Depends(verify_api_key)
) -> UploadComplete:
    """Complete multipart upload and start scan"""
    try:
        if not is_valid_upload_id(upload_id):
            raise HTTPException(status_code=400, detail="Invalid upload id")
        numbers = [p.PartNumber for p in parts]
        if len(set(numbers)) != len(numbers):
            raise HTTPException(status_code=400, detail="Duplicate part numbers")

        # Stream the parts into one file on disk, then validate and scan it
        path, _size = await asyncio.to_thread(
            minio_client.assemble_upload, upload_id, sorted(numbers))
        scan_id = await _start_archive_scan(path, background_tasks)

        return UploadComplete(
            upload_id=upload_id,
            scan_id=scan_id,
            status="processing"
        )
    except Exception as e:
        raise _http_error(e, f"Completing upload {upload_id} failed")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
