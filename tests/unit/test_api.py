"""End-to-end API behaviour (real app + pyzipper, fake clamd/Redis/S3)."""
import pytest

from zipkit import EICAR, make_zip


def post_zip(client, data, endpoint="/scan"):
    return client.post(endpoint, files={"file": ("scan.zip", data, "application/zip")})


def result_of(client, scan_id):
    r = client.get(f"/scan/{scan_id}")
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------- auth -----

PROTECTED = [
    ("get", "/stats"),
    ("get", "/scan/some-id"),
    ("post", "/scan"),
    ("post", "/scan/test"),
    ("post", "/upload/init"),
    ("get", "/upload/some-id/part/1"),
    ("post", "/upload/some-id/complete"),
]


@pytest.mark.parametrize("method,path", PROTECTED)
def test_missing_api_key_is_rejected(anon_client, method, path):
    r = getattr(anon_client, method)(path)
    assert r.status_code in (401, 403)


@pytest.mark.parametrize("method,path", PROTECTED)
def test_wrong_api_key_is_rejected(anon_client, method, path):
    r = getattr(anon_client, method)(path, headers={"X-API-Key": "definitely-not-the-key"})
    assert r.status_code == 403


def test_old_default_key_is_rejected(anon_client):
    r = anon_client.get("/stats", headers={"X-API-Key": "your-secret-api-key"})
    assert r.status_code == 403


def test_correct_api_key_is_accepted(client):
    assert client.get("/stats").status_code == 200


# ------------------------------------------------------- single files ------

def test_eicar_single_file_is_flagged(client):
    r = client.post("/scan/test", files={"file": ("eicar.txt", EICAR)})
    body = r.json()
    assert r.status_code == 200
    assert body["status"] == "completed"
    assert body["infected_files"] == 1
    assert body["results"][0]["is_malicious"] is True
    assert body["results"][0]["threat_name"] == "Eicar-Signature"


def test_clean_single_file_is_clean(client):
    body = client.post("/scan/test", files={"file": ("a.txt", b"hello")}).json()
    assert body["status"] == "completed"
    assert body["infected_files"] == 0
    assert body["results"][0]["is_malicious"] is False


# -------------------------------------------------------------- zips -------

def test_aes_encrypted_zip_is_extracted_and_scanned(client, app_state, zip_password):
    data = make_zip([("docs/clean.txt", b"hello"), ("eicar.txt", EICAR)], zip_password)
    r = post_zip(client, data)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "pending"          # scan runs in the background

    result = result_of(client, body["scan_id"])
    assert result["status"] == "completed"
    assert result["total_files"] == 2
    assert result["infected_files"] == 1
    by_name = {f["filename"]: f for f in result["results"]}
    assert by_name["docs/clean.txt"]["is_malicious"] is False
    assert by_name["eicar.txt"]["threat_name"] == "Eicar-Signature"

    # extracted files were stored under the scan id
    stored = {k for k in app_state.minio.client.objects}
    assert stored == {f"{body['scan_id']}/docs/clean.txt", f"{body['scan_id']}/eicar.txt"}


def test_unencrypted_zip_is_still_accepted(client):
    r = post_zip(client, make_zip([("a.txt", b"hi")]))
    assert r.status_code == 200
    assert result_of(client, r.json()["scan_id"])["status"] == "completed"


def test_wrong_zip_password_is_400(client):
    r = post_zip(client, make_zip([("a.txt", b"hi")], "some-other-password"))
    assert r.status_code == 400
    assert "password" in r.json()["detail"].lower()


def test_not_a_zip_is_400_not_500(client):
    # Regression: pyzipper 0.4 raises its own BadZipFile, which once surfaced as a 500.
    r = post_zip(client, b"this is definitely not a zip file")
    assert r.status_code == 400
    assert r.json()["detail"] == "Invalid ZIP file format"


def test_truncated_zip_is_400(client, zip_password):
    data = make_zip([("a.txt", b"hello" * 100)], zip_password)
    r = post_zip(client, data[: len(data) // 2])
    assert r.status_code == 400


def test_empty_upload_is_400(client):
    assert post_zip(client, b"").status_code == 400


def test_zip_with_no_files_completes_cleanly(client, zip_password):
    r = post_zip(client, make_zip([], zip_password))
    assert r.status_code == 200
    result = result_of(client, r.json()["scan_id"])
    assert (result["status"], result["total_files"]) == ("completed", 0)


# ------------------------------------------------------------ limits -------

def test_too_many_files_is_413(client, app_state, zip_password, monkeypatch):
    monkeypatch.setattr(app_state.settings, "max_zip_entries", 5)
    r = post_zip(client, make_zip([(f"f{i}.txt", b"x") for i in range(6)], zip_password))
    assert r.status_code == 413
    assert "too many files" in r.json()["detail"]
    assert not app_state.minio.client.objects


def test_exactly_the_file_count_limit_is_allowed(client, app_state, zip_password, monkeypatch):
    monkeypatch.setattr(app_state.settings, "max_zip_entries", 5)
    r = post_zip(client, make_zip([(f"f{i}.txt", b"x") for i in range(5)], zip_password))
    assert r.status_code == 200


def test_oversized_single_file_is_413(client, app_state, zip_password, monkeypatch):
    monkeypatch.setattr(app_state.settings, "max_file_bytes", 100)
    r = post_zip(client, make_zip([("big.bin", b"\0" * 101)], zip_password))
    assert r.status_code == 413
    assert not app_state.minio.client.objects


def test_total_expanded_size_limit_is_413(client, app_state, zip_password, monkeypatch):
    monkeypatch.setattr(app_state.settings, "max_file_bytes", 1000)
    monkeypatch.setattr(app_state.settings, "max_extracted_bytes", 1500)
    items = [(f"f{i}.bin", b"\0" * 600) for i in range(3)]       # 1800 > 1500
    assert post_zip(client, make_zip(items, zip_password)).status_code == 413


def test_zip_bomb_is_rejected_before_anything_is_read(client, app_state, zip_password):
    # ~40 KB on the wire, 201 MB declared: over the default 200 MB per-file limit.
    bomb = make_zip([("zeros.bin", b"\0" * (201 * 1024 * 1024))], zip_password)
    assert len(bomb) < 1024 * 1024
    r = post_zip(client, bomb)
    assert r.status_code == 413
    assert not app_state.minio.client.objects


@pytest.mark.parametrize("name", ["../../evil.txt", "/etc/passwd", "..\\..\\evil.txt"])
def test_path_traversal_names_are_rejected(client, app_state, zip_password, name):
    r = post_zip(client, make_zip([(name, b"x")], zip_password))
    assert r.status_code == 413
    assert "Unsafe path" in r.json()["detail"]
    assert not app_state.minio.client.objects


# ----------------------------------------------------- scan state ----------

def test_unknown_scan_is_404_not_500(client):
    assert client.get("/scan/does-not-exist").status_code == 404


def test_stats_count_scans_and_infections(client, zip_password):
    post_zip(client, make_zip([("a.txt", b"ok"), ("e.txt", EICAR)], zip_password))
    client.post("/scan/test", files={"file": ("c.txt", b"clean")})
    stats = client.get("/stats").json()
    assert stats["total_scans"] == 2
    assert stats["completed_scans"] == 2
    assert stats["failed_scans"] == 0
    assert stats["total_files_scanned"] == 3
    assert stats["total_infections"] == 1
    assert stats["clamd_status"] is True
    assert stats["clamd_version"] == "ClamAV 1.5.5"


# ------------------------------------------------- clamd failure modes -----

def test_clamd_down_marks_scan_failed_and_never_clean(client, clamd):
    clamd.stop()
    body = client.post("/scan/test", files={"file": ("eicar.txt", EICAR)}).json()
    assert body["status"] == "failed"
    assert body["infected_files"] == 0
    assert body["results"] == []            # no verdict was produced
    assert body["error"] == "Virus scanner unavailable"       # no host/port/errno details


def test_clamd_down_during_zip_scan_is_failed(client, clamd, zip_password):
    clamd.stop()
    r = post_zip(client, make_zip([("a.txt", b"x")], zip_password))
    assert r.status_code == 200             # accepted; failure shows up when polling
    result = result_of(client, r.json()["scan_id"])
    assert result["status"] == "failed"
    assert result["completed_at"] is not None


def test_clamd_error_reply_is_failed_not_reported_as_threat(client, clamd):
    clamd.mode = "error"
    body = client.post("/scan/test", files={"file": ("a.txt", b"x")}).json()
    assert body["status"] == "failed"
    assert body["infected_files"] == 0
    assert body["error"] == "Virus scanner could not process the file"


def test_failed_scans_are_counted_in_stats(client, clamd):
    clamd.mode = "error"
    client.post("/scan/test", files={"file": ("a.txt", b"x")})
    clamd.mode = "normal"
    stats = client.get("/stats").json()
    assert stats["failed_scans"] == 1 and stats["completed_scans"] == 0


def test_stats_still_work_when_clamd_is_down(client, clamd):
    clamd.stop()
    stats = client.get("/stats").json()
    assert stats["clamd_status"] is False
    assert "clamd_version" not in stats


def test_clamd_recovers_after_outage(client, clamd):
    clamd.stop()
    assert client.post("/scan/test", files={"file": ("a.txt", b"x")}).json()["status"] == "failed"
    # bring it back (the fixture restarts the listener on the same port)
    import asyncio
    clamd._server = asyncio.run_coroutine_threadsafe(
        asyncio.start_server(clamd._handle, "127.0.0.1", clamd.port), clamd._loop).result(5)
    assert client.post("/scan/test", files={"file": ("a.txt", b"x")}).json()["status"] == "completed"


# ---------------------------------------------------------- multipart ------

def test_multipart_rejects_non_zip_name(client):
    r = client.post("/upload/init", json={"filename": "evil.exe", "file_size": 10})
    assert r.status_code == 400


def test_multipart_rejects_oversized_file(client):
    r = client.post("/upload/init", json={"filename": "a.zip", "file_size": 2 * 1024**3})
    assert r.status_code == 400


def test_multipart_presigned_url_is_a_string(client):
    upload_id = client.post("/upload/init", json={"filename": "a.zip", "file_size": 10}).json()
    r = client.get(f"/upload/{upload_id}/part/1")
    assert r.status_code == 200
    body = r.json()
    assert isinstance(body["url"], str) and body["url"].startswith("http://localhost:9020/")
    assert body["part_number"] == 1


def test_multipart_complete_scans_the_assembled_zip(client, app_state, zip_password):
    upload_id = client.post("/upload/init", json={"filename": "a.zip", "file_size": 10}).json()
    data = make_zip([("clean.txt", b"ok"), ("eicar.txt", EICAR)], zip_password)
    half = len(data) // 2
    app_state.minio.client.objects[f"{upload_id}/part_1"] = data[:half]
    app_state.minio.client.objects[f"{upload_id}/part_2"] = data[half:]

    r = client.post(f"/upload/{upload_id}/complete", json=[{"PartNumber": 2}, {"PartNumber": 1}])
    assert r.status_code == 200
    result = result_of(client, r.json()["scan_id"])
    assert result["status"] == "completed" and result["infected_files"] == 1
    assert f"{upload_id}/part_1" not in app_state.minio.client.objects   # parts cleaned up


def test_multipart_complete_with_wrong_password_is_400(client, app_state):
    upload_id = client.post("/upload/init", json={"filename": "a.zip", "file_size": 10}).json()
    app_state.minio.client.objects[f"{upload_id}/part_1"] = make_zip([("a.txt", b"x")], "wrong-password-1")
    r = client.post(f"/upload/{upload_id}/complete", json=[{"PartNumber": 1}])
    assert r.status_code == 400


def test_multipart_complete_with_non_zip_is_400(client, app_state):
    upload_id = client.post("/upload/init", json={"filename": "a.zip", "file_size": 10}).json()
    app_state.minio.client.objects[f"{upload_id}/part_1"] = b"not a zip"
    r = client.post(f"/upload/{upload_id}/complete", json=[{"PartNumber": 1}])
    assert r.status_code == 400
