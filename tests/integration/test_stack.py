"""Smoke/regression tests through the real stack (API + ClamAV + Redis + RustFS)."""
import os
import subprocess
import time
from pathlib import Path

import pytest
import requests

from stackkit import API_URL, FRONTEND_URL, ROOT, wait_for_scan
from zipkit import EICAR, make_zip


def post_zip(api, data):
    return api.post(f"{api.base}/scan", files={"file": ("scan.zip", data, "application/zip")})


# ---------------------------------------------------------------- auth -----

def test_requests_without_or_with_wrong_key_are_rejected():
    assert requests.get(f"{API_URL}/stats").status_code in (401, 403)
    r = requests.get(f"{API_URL}/stats", headers={"X-API-Key": "wrong-wrong-wrong-wrong"})
    assert r.status_code == 403


def test_old_default_key_no_longer_works():
    r = requests.get(f"{API_URL}/stats", headers={"X-API-Key": "your-secret-api-key"})
    assert r.status_code == 403


def test_responses_advertise_the_rate_limit(api):
    r = api.get(f"{api.base}/stats")
    assert int(r.headers["X-RateLimit-Limit"]) > 0
    assert 0 <= int(r.headers["X-RateLimit-Remaining"]) <= int(r.headers["X-RateLimit-Limit"])


# ------------------------------------------------- real ClamAV verdicts ----

def test_real_clamav_detects_eicar(api):
    r = api.post(f"{api.base}/scan/test", files={"file": ("eicar.txt", EICAR)})
    body = r.json()
    assert body["status"] == "completed" and body["infected_files"] == 1
    assert "Eicar" in body["results"][0]["threat_name"]


def test_real_clamav_passes_clean_file(api):
    body = api.post(f"{api.base}/scan/test", files={"file": ("a.txt", b"hello")}).json()
    assert body["status"] == "completed" and body["infected_files"] == 0


def test_encrypted_zip_end_to_end(api, zip_password):
    data = make_zip([("docs/clean.txt", b"hello"), ("eicar.txt", EICAR)], zip_password)
    r = post_zip(api, data)
    assert r.status_code == 200 and r.json()["status"] == "pending"
    result = wait_for_scan(api, r.json()["scan_id"])
    assert result["status"] == "completed"
    assert result["total_files"] == 2 and result["infected_files"] == 1
    assert {f["filename"] for f in result["results"] if f["is_malicious"]} == {"eicar.txt"}


def test_repo_sample_zip_with_legacy_password_is_rejected_or_scanned(api):
    # tests/test.zip predates the generated password; either outcome is a clean,
    # well-formed response (never a 500).
    data = (ROOT / "tests" / "test.zip").read_bytes()
    assert post_zip(api, data).status_code in (200, 400)


# ------------------------------------------------- errors and limits -------

def test_wrong_password_is_400(api):
    assert post_zip(api, make_zip([("a.txt", b"x")], "not-the-password-123")).status_code == 400


def test_not_a_zip_is_400(api):
    assert post_zip(api, b"not a zip at all").status_code == 400


def test_too_many_files_is_413(api, zip_password):
    items = [(f"f{i}.txt", b"x") for i in range(1100)]
    r = post_zip(api, make_zip(items, zip_password))
    assert r.status_code == 413


def test_zip_bomb_is_413_quickly(api, zip_password):
    bomb = make_zip([("zeros.bin", b"\0" * (210 * 1024 * 1024))], zip_password)
    start = time.time()
    r = post_zip(api, bomb)
    assert r.status_code == 413
    assert time.time() - start < 10      # rejected from headers, not by extracting


def test_path_traversal_is_413(api, zip_password):
    assert post_zip(api, make_zip([("../../evil.txt", b"x")], zip_password)).status_code == 413


def test_unknown_scan_is_404(api):
    assert api.get(f"{api.base}/scan/does-not-exist").status_code == 404


# ------------------------------------------------------- health/stats ------

def test_stats_report_healthy_and_fresh_signatures(api):
    stats = api.get(f"{api.base}/stats").json()
    assert stats["clamd_status"] is True
    assert stats["signatures_age_hours"] < 7 * 24, \
        f"ClamAV signatures are stale ({stats['signatures_updated']}); is freshclam running?"


# ------------------------------------------------------------ multipart ----

def test_multipart_presigned_upload_round_trip(api, zip_password):
    upload_id = api.post(f"{api.base}/upload/init",
                         json={"filename": "t.zip", "file_size": 1000}).json()
    url = api.get(f"{api.base}/upload/{upload_id}/part/1").json()["url"]
    data = make_zip([("clean.txt", b"ok"), ("eicar.txt", EICAR)], zip_password)
    try:
        put = requests.put(url, data=data, timeout=10)
    except requests.ConnectionError:
        pytest.skip(f"object storage not reachable at {url.split('/scans/')[0]} (S3_BIND?)")
    assert put.status_code == 200
    r = api.post(f"{api.base}/upload/{upload_id}/complete", json=[{"PartNumber": 1}])
    assert r.status_code == 200
    result = wait_for_scan(api, r.json()["scan_id"])
    assert result["status"] == "completed" and result["infected_files"] == 1


def test_large_multipart_upload_through_real_storage(api, zip_password):
    """~24 MB incompressible archive in 6 MB parts, streamed through RustFS and scanned."""
    archive = make_zip([("data.bin", os.urandom(24 * 1024 * 1024)), ("eicar.txt", EICAR)], zip_password)
    upload_id = api.post(f"{api.base}/upload/init",
                         json={"filename": "big.zip", "file_size": len(archive)}).json()
    part_size = 6 * 1024 * 1024
    parts = []
    for n, offset in enumerate(range(0, len(archive), part_size), start=1):
        url = api.get(f"{api.base}/upload/{upload_id}/part/{n}").json()["url"]
        try:
            put = requests.put(url, data=archive[offset:offset + part_size], timeout=60)
        except requests.ConnectionError:
            pytest.skip("object storage not reachable from the test host (S3_BIND?)")
        assert put.status_code == 200
        parts.append({"PartNumber": n, "ETag": put.headers.get("ETag", "").strip('"')})
    assert len(parts) >= 4

    r = api.post(f"{api.base}/upload/{upload_id}/complete", json=parts, timeout=120)
    assert r.status_code == 200, r.text
    result = wait_for_scan(api, r.json()["scan_id"], timeout=120)
    assert result["status"] == "completed", result.get("error")
    assert result["total_files"] == 2 and result["infected_files"] == 1


def test_multipart_with_a_part_never_uploaded_is_400(api):
    upload_id = api.post(f"{api.base}/upload/init",
                         json={"filename": "x.zip", "file_size": 10}).json()
    r = api.post(f"{api.base}/upload/{upload_id}/complete", json=[{"PartNumber": 1}])
    assert r.status_code == 400 and "Part 1" in r.json()["detail"]


def test_zero_byte_file_inside_a_zip_is_stored_and_scanned(api, zip_password):
    r = post_zip(api, make_zip([("empty.txt", b""), ("a.txt", b"x")], zip_password))
    assert r.status_code == 200
    result = wait_for_scan(api, r.json()["scan_id"])
    assert result["status"] == "completed", result.get("error")
    assert result["total_files"] == 2


# ------------------------------------------------------------- frontend ----

def _frontend_scan(files):
    """POST files to the web frontend like the browser form; return the final scan status."""
    try:
        requests.get(FRONTEND_URL, timeout=3)
    except requests.RequestException:
        pytest.skip(f"frontend not running at {FRONTEND_URL}")
    import re
    s = requests.Session()
    r = s.post(f"{FRONTEND_URL}/scan", files=files)
    assert r.status_code == 200, r.text[:300]                 # followed the redirect to /results
    assert "Error during scan" not in r.text, re.sub(r"\s+", " ", r.text)[:400]
    scan_id = re.search(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", r.text).group(0)
    deadline = time.time() + 30
    while time.time() < deadline:
        status = s.get(f"{FRONTEND_URL}/api/scan-status/{scan_id}").json()
        if status["status"] in ("completed", "failed"):
            break
        time.sleep(0.5)
    return status


def test_frontend_multiple_files_are_zipped_encrypted_and_scanned():
    status = _frontend_scan([("file", ("clean.txt", b"hello")), ("file", ("eicar.txt", EICAR))])
    assert status["status"] == "completed" and status["infected_files"] == 1


@pytest.mark.parametrize("name,data,infected", [
    ("clean.txt", b"hello", 0),
    ("eicar.txt", EICAR, 1),
])
def test_frontend_single_plain_file_is_scanned(name, data, infected):
    status = _frontend_scan([("file", (name, data))])
    assert status["status"] == "completed" and status["infected_files"] == infected


def test_frontend_single_zip_is_forwarded_to_the_scan_endpoint(zip_password):
    data = make_zip([("a.txt", b"x"), ("eicar.txt", EICAR)], zip_password)
    status = _frontend_scan([("file", ("bundle.zip", data, "application/zip"))])
    assert status["status"] == "completed" and status["total_files"] == 2 and status["infected_files"] == 1


# ----------------------------------------------------------- destructive ---

@pytest.mark.destructive
def test_clamd_down_fails_the_scan_then_recovers(api):
    """Stops the real clamav container, checks the failure mode, restarts it."""
    def compose(*args):
        return subprocess.run(["docker", "compose", *args], cwd=ROOT,
                              capture_output=True, text=True, timeout=120)

    assert compose("stop", "clamav").returncode == 0
    try:
        body = api.post(f"{api.base}/scan/test", files={"file": ("eicar.txt", EICAR)}).json()
        assert body["status"] == "failed"            # never "clean"
        assert body["infected_files"] == 0 and body["results"] == []
        assert api.get(f"{api.base}/stats").json()["clamd_status"] is False
    finally:
        compose("start", "clamav")
        deadline = time.time() + 240
        while time.time() < deadline:
            if api.get(f"{api.base}/stats").json().get("clamd_status") is True:
                break
            time.sleep(3)
        else:
            pytest.fail("clamd did not come back within 240s")

    body = api.post(f"{api.base}/scan/test", files={"file": ("eicar.txt", EICAR)}).json()
    assert body["status"] == "completed" and body["infected_files"] == 1


@pytest.mark.destructive
def test_scan_results_survive_redis_container_recreation(api):
    """Re-creates the redis container (not just a restart) and expects the data back."""
    r = api.post(f"{api.base}/scan/test", files={"file": ("eicar.txt", EICAR)})
    scan_id = r.json()["scan_id"]
    before = api.get(f"{api.base}/scan/{scan_id}").json()
    stats_before = api.get(f"{api.base}/stats").json()["total_scans"]

    done = subprocess.run(["docker", "compose", "up", "-d", "--force-recreate", "--no-deps", "redis"],
                          cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr

    deadline = time.time() + 60
    while True:
        try:
            after = api.get(f"{api.base}/scan/{scan_id}")
            if after.status_code == 200:
                break
        except requests.RequestException:
            pass
        assert time.time() < deadline, "API did not recover after redis was re-created"
        time.sleep(2)
    assert after.json() == before
    assert api.get(f"{api.base}/stats").json()["total_scans"] >= stats_before


@pytest.mark.destructive
def test_wrong_keys_lock_the_client_out_then_it_recovers():
    """Locks this machine out of the API for up to one rate-limit window (~60 s),
    so it only runs on request and waits for the lockout to end."""
    from stackkit import API_KEY
    bad = {"X-API-Key": "wrong-wrong-wrong-wrong"}
    codes = [requests.get(f"{API_URL}/stats", headers=bad).status_code for _ in range(15)]
    assert 429 in codes, f"never locked out: {codes}"
    assert set(codes) <= {403, 429}

    blocked = requests.get(f"{API_URL}/stats", headers={"X-API-Key": API_KEY})
    assert blocked.status_code == 429            # even the right key, while locked out
    wait = int(blocked.headers["Retry-After"])
    assert 1 <= wait <= 60

    time.sleep(wait + 1)
    assert requests.get(f"{API_URL}/stats", headers={"X-API-Key": API_KEY}).status_code == 200


@pytest.mark.destructive
def test_storage_outage_gives_generic_errors_and_logs_the_details(api, zip_password):
    """Stops the object store. Clients must see only generic text + a ref; the real
    error (host names, ports, traceback) must be in the API log under that ref."""
    import re

    def compose(*args):
        return subprocess.run(["docker", "compose", *args], cwd=ROOT,
                              capture_output=True, text=True, timeout=120)

    # a part uploaded while storage is still up
    data = make_zip([("a.txt", b"hello")], zip_password)
    upload_id = api.post(f"{api.base}/upload/init", json={"filename": "o.zip", "file_size": len(data)}).json()
    url = api.get(f"{api.base}/upload/{upload_id}/part/1").json()["url"]
    try:
        assert requests.put(url, data=data, timeout=10).status_code == 200
    except requests.ConnectionError:
        pytest.skip("object storage not reachable from the test host (S3_BIND?)")

    assert compose("stop", "rustfs").returncode == 0
    try:
        # 1) assembling the upload needs storage -> unexpected error -> generic 500
        r = api.post(f"{api.base}/upload/{upload_id}/complete", json=[{"PartNumber": 1}])
        assert r.status_code == 500
        ref = re.fullmatch(r"Internal server error \(ref: ([0-9a-f]{8})\)", r.json()["detail"]).group(1)
        for leak in ("rustfs", "9000", "Max retries", "urllib3", "Traceback"):
            assert leak not in r.text, f"{leak!r} leaked to the client: {r.text}"

        # 2) a scan whose entries must be archived fails with a generic message + ref
        scan = api.post(f"{api.base}/scan", files={"file": ("a.zip", data, "application/zip")})
        assert scan.status_code == 200
        result = wait_for_scan(api, scan.json()["scan_id"])
        assert result["status"] == "failed"
        scan_ref = re.fullmatch(r"Internal error while scanning \(ref: ([0-9a-f]{8})\)", result["error"]).group(1)

        # 3) the real details are in the API log under those refs
        log = compose("logs", "--no-color", "api").stdout
        for each in (ref, scan_ref):
            block = [ln for ln in log.splitlines() if f"ref: {each}" in ln]
            assert block, f"ref {each} not found in the API log"
            assert "rustfs" in log or "9000" in log           # the detail that must NOT reach clients
        assert "Traceback" in log
    finally:
        compose("start", "rustfs")
        deadline = time.time() + 90
        while time.time() < deadline:            # wait until storage accepts uploads again
            try:
                uid = api.post(f"{api.base}/upload/init", json={"filename": "w.zip", "file_size": 1}).json()
                purl = api.get(f"{api.base}/upload/{uid}/part/1").json()["url"]
                if requests.put(purl, data=b"x", timeout=5).status_code == 200:
                    break
            except requests.RequestException:
                pass
            time.sleep(2)
        else:
            pytest.fail("object storage did not come back within 90s")
