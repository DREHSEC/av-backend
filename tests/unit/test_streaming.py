"""Large uploads are streamed (bounded memory), temp files are always cleaned
up, multipart input is validated, and interrupted scans are recovered."""
import asyncio
import io
import os
import re
import tracemalloc

import pytest

from app.models import ScanStatus
from zipkit import EICAR, make_zip

MB = 1024 * 1024


def post_zip(client, data, endpoint="/scan"):
    return client.post(endpoint, files={"file": ("scan.zip", data, "application/zip")})


def result_of(client, scan_id):
    return client.get(f"/scan/{scan_id}").json()


def peak_memory_of(fn):
    """Peak Python heap growth while fn() runs (data built beforehand doesn't count)."""
    tracemalloc.start()
    try:
        out = fn()
        return out, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


# ------------------------------------------------------ bounded memory -----

def test_large_zip_upload_is_streamed_through_scan_and_storage(client, app_state, zip_password):
    size = 120 * MB
    archive = make_zip([("zeros.bin", b"\0" * size)], zip_password)   # tiny on the wire
    r, peak = peak_memory_of(lambda: post_zip(client, archive))
    assert r.status_code == 200
    result = result_of(client, r.json()["scan_id"])
    assert result["status"] == "completed"
    assert app_state.clamd.bytes_received == size                      # every byte reached clamd
    assert app_state.minio.client.objects[f"{r.json()['scan_id']}/zeros.bin"].size == size
    assert peak < 20 * MB, f"peak heap {peak / MB:.1f} MB for a {size // MB} MB file"


def test_large_multipart_upload_is_streamed_from_parts_to_scan(client, app_state, zip_password):
    payload = os.urandom(30 * MB)                                       # incompressible
    archive = make_zip([("data.bin", payload), ("eicar.txt", EICAR)], zip_password)
    upload_id = client.post("/upload/init", json={"filename": "big.zip", "file_size": len(archive)}).json()
    third = len(archive) // 3
    objs = app_state.minio.client.objects
    objs[f"{upload_id}/part_1"] = archive[:third]
    objs[f"{upload_id}/part_2"] = archive[third:2 * third]
    objs[f"{upload_id}/part_3"] = archive[2 * third:]
    parts = [{"PartNumber": n, "ETag": "x"} for n in (1, 2, 3)]

    r, peak = peak_memory_of(lambda: client.post(f"/upload/{upload_id}/complete", json=parts))
    assert r.status_code == 200
    result = result_of(client, r.json()["scan_id"])
    assert result["status"] == "completed" and result["infected_files"] == 1
    assert app_state.clamd.bytes_received >= 30 * MB
    assert objs[f"final_{upload_id}"].size == len(archive)             # assembled archive kept
    assert not [k for k in objs if "/part_" in k]                      # parts removed
    assert peak < 16 * MB, f"peak heap {peak / MB:.1f} MB for a {len(archive) // MB} MB upload"


def test_upload_is_spooled_to_disk_in_bounded_chunks(app_state):
    """The request body is copied to disk chunk by chunk, never read in one go."""
    import main

    class RecordingUpload:
        def __init__(self, data):
            self._buf, self.requested = io.BytesIO(data), []

        async def read(self, n=-1):
            self.requested.append(n)
            return self._buf.read(n)

    data = os.urandom(8 * MB + 123)
    upload = RecordingUpload(data)
    path = asyncio.run(main._spool_upload(upload, limit=64 * MB))
    try:
        assert open(path, "rb").read() == data
        assert all(0 < n <= MB for n in upload.requested), upload.requested
        assert len(upload.requested) >= 9                      # several reads, not one
    finally:
        os.unlink(path)


def test_scan_stream_accepts_a_file_object(app_state):
    payload = b"x" * (300 * 1024) + EICAR + b"y" * 1000
    infected, threat = asyncio.run(app_state.scanner.scan_stream(io.BytesIO(payload)))
    assert (infected, threat) == (True, "Eicar-Signature")


def test_zero_byte_file_in_zip(client, app_state, zip_password):
    r = post_zip(client, make_zip([("empty.txt", b""), ("a.txt", b"x")], zip_password))
    assert r.status_code == 200
    assert result_of(client, r.json()["scan_id"])["status"] == "completed"
    assert app_state.minio.client.objects[f"{r.json()['scan_id']}/empty.txt"] == b""


# --------------------------------------------------- size limits / temp -----

def test_upload_larger_than_limit_is_413_and_nothing_is_left_on_disk(client, app_state, monkeypatch):
    monkeypatch.setattr(app_state.settings, "max_upload_bytes", 1000)
    assert post_zip(client, b"A" * 5000).status_code == 413
    # (fixture teardown asserts the work dir is empty)


def test_single_file_endpoint_enforces_the_file_size_limit(client, app_state, monkeypatch):
    monkeypatch.setattr(app_state.settings, "max_file_bytes", 1000)
    r = client.post("/scan/test", files={"file": ("big.bin", b"A" * 5000)})
    assert r.status_code == 413


def test_temp_files_are_removed_after_a_successful_scan(client, app_state, zip_password):
    post_zip(client, make_zip([("a.txt", b"x")], zip_password))
    assert os.listdir(app_state.work_dir) == []


def test_temp_files_are_removed_after_a_failed_scan(client, app_state, zip_password):
    app_state.clamd.stop()
    r = post_zip(client, make_zip([("a.txt", b"x")], zip_password))
    assert result_of(client, r.json()["scan_id"])["status"] == "failed"
    assert os.listdir(app_state.work_dir) == []


def test_temp_files_are_removed_when_the_archive_is_rejected(client, app_state, zip_password):
    for data in (b"not a zip", make_zip([("a.txt", b"x")], "wrong-password-1"),
                 make_zip([("../x", b"x")], zip_password)):
        assert post_zip(client, data).status_code in (400, 413)
    assert os.listdir(app_state.work_dir) == []


def test_storage_failure_fails_the_scan_not_the_server(client, app_state, zip_password, monkeypatch):
    def boom(*a, **kw):
        raise RuntimeError("storage unavailable")
    monkeypatch.setattr(app_state.minio, "store_stream", boom)
    r = post_zip(client, make_zip([("a.txt", b"x")], zip_password))
    result = result_of(client, r.json()["scan_id"])
    assert result["status"] == "failed"
    assert re.fullmatch(r"Internal error while scanning \(ref: [0-9a-f]{8}\)", result["error"])
    assert "storage unavailable" not in result["error"]


def test_startup_cleanup_removes_stale_temp_files(app_state):
    for name in ("leftover1.zip", "leftover2.zip"):
        open(os.path.join(app_state.work_dir, name), "wb").write(b"x")
    assert app_state.minio.cleanup_work_dir() == 2
    assert os.listdir(app_state.work_dir) == []


# ------------------------------------------------ multipart validation -----

def test_upload_ids_are_unique_and_filenames_sanitised(client):
    ids = {client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).json() for _ in range(3)}
    assert len(ids) == 3
    nasty = client.post("/upload/init", json={"filename": "../../etc/pa ss\"wd.zip", "file_size": 1}).json()
    assert re.fullmatch(r"upload_\d+_[0-9a-f]{12}_[A-Za-z0-9._-]+", nasty)
    assert nasty.endswith("_pa_ss_wd.zip")          # basename kept, unsafe characters replaced


@pytest.mark.parametrize("bad_id", ["upload_x", "upload_1_zz_a.zip", "other_1_0123456789ab_a.zip"])
def test_invalid_upload_ids_are_rejected(client, bad_id):
    assert client.get(f"/upload/{bad_id}/part/1").status_code == 400
    assert client.post(f"/upload/{bad_id}/complete", json=[{"PartNumber": 1}]).status_code == 400


@pytest.mark.parametrize("n", [0, -1, 10001])
def test_part_number_must_be_in_s3_range(client, n):
    uid = client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).json()
    assert client.get(f"/upload/{uid}/part/{n}").status_code == 400


def test_complete_with_a_missing_part_is_400(client, app_state, zip_password):
    uid = client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).json()
    app_state.minio.client.objects[f"{uid}/part_1"] = make_zip([("a.txt", b"x")], zip_password)
    r = client.post(f"/upload/{uid}/complete", json=[{"PartNumber": 1}, {"PartNumber": 2}])
    assert r.status_code == 400 and "Part 2" in r.json()["detail"]


def test_complete_with_duplicate_or_invalid_parts(client):
    uid = client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).json()
    assert client.post(f"/upload/{uid}/complete", json=[{"PartNumber": 1}, {"PartNumber": 1}]).status_code == 400
    assert client.post(f"/upload/{uid}/complete", json=[{"PartNumber": 0}]).status_code == 422
    assert client.post(f"/upload/{uid}/complete", json=[{"ETag": "abc"}]).status_code == 422
    assert client.post(f"/upload/{uid}/complete", json=[]).status_code == 400


def test_assembled_upload_over_the_limit_is_413(client, app_state, monkeypatch):
    uid = client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).json()
    app_state.minio.client.objects[f"{uid}/part_1"] = b"A" * 5000
    monkeypatch.setattr(app_state.settings, "max_upload_bytes", 1000)
    assert client.post(f"/upload/{uid}/complete", json=[{"PartNumber": 1}]).status_code == 413


def test_complete_accepts_parts_in_any_order_and_extra_fields(client, app_state, zip_password):
    uid = client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).json()
    data = make_zip([("a.txt", b"hello")], zip_password)
    half = len(data) // 2
    app_state.minio.client.objects[f"{uid}/part_1"] = data[:half]
    app_state.minio.client.objects[f"{uid}/part_2"] = data[half:]
    r = client.post(f"/upload/{uid}/complete",
                    json=[{"PartNumber": 2, "ETag": "b"}, {"PartNumber": 1, "ETag": "a"}])
    assert r.status_code == 200
    assert result_of(client, r.json()["scan_id"])["status"] == "completed"


# ------------------------------------------------------- restart recovery --

def test_interrupted_scans_are_marked_failed_on_startup(client, app_state):
    scanner = app_state.scanner

    async def seed():
        ids = {}
        for status in (ScanStatus.PENDING, ScanStatus.SCANNING, ScanStatus.COMPLETED, ScanStatus.FAILED):
            result = await scanner.create_scan(f"id-{status.value}", 1)
            result.status = status
            await scanner._save(result)
            ids[status] = result.scan_id
        return ids

    asyncio.run(seed())
    assert asyncio.run(scanner.recover_interrupted()) == 2

    for name in ("pending", "scanning"):
        body = result_of(client, f"id-{name}")
        assert body["status"] == "failed" and "restart" in body["error"]
        assert body["completed_at"] is not None
    assert result_of(client, "id-completed")["status"] == "completed"   # untouched
    assert client.get("/stats").json()["failed_scans"] == 2
    assert asyncio.run(scanner.recover_interrupted()) == 0               # idempotent
