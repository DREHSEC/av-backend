"""Exception text never reaches API clients; it is logged with a matching reference."""
import ast
import logging
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import main
from fakekit import API_KEY
from zipkit import make_zip

REF = r"[0-9a-f]{8}"
GENERIC_500 = re.compile(rf"Internal server error \(ref: ({REF})\)")
SECRET = "db password hunter2 at 10.0.0.5:5432 (/srv/internal/path.py)"


def boom(*args, **kwargs):
    raise RuntimeError(f"unexpected: {SECRET}")


async def aboom(*args, **kwargs):
    raise RuntimeError(f"unexpected: {SECRET}")


def assert_generic_500(response, caplog):
    """Generic body, no secrets, and the real error + traceback logged under the same ref."""
    assert response.status_code == 500
    assert SECRET not in response.text and "hunter2" not in response.text
    ref = GENERIC_500.fullmatch(response.json()["detail"]).group(1)
    records = [r for r in caplog.records if ref in r.getMessage()]
    assert records, f"nothing logged for ref {ref}"
    assert SECRET in records[0].getMessage()                      # full detail is in the log...
    assert records[0].exc_info and records[0].exc_info[1] is not None   # ...with a traceback
    return ref


@pytest.fixture(autouse=True)
def _capture(caplog):
    caplog.set_level(logging.INFO)


# ----------------------------------------------------- endpoint 500s -------

def test_unexpected_error_in_scan_upload(client, app_state, zip_password, monkeypatch, caplog):
    monkeypatch.setattr(app_state.minio, "open_zip", boom)
    r = client.post("/scan", files={"file": ("a.zip", make_zip([("a.txt", b"x")], zip_password))})
    assert_generic_500(r, caplog)


def test_unexpected_error_in_single_file_scan(client, app_state, monkeypatch, caplog):
    monkeypatch.setattr(app_state.scanner, "start_scan", aboom)
    r = client.post("/scan/test", files={"file": ("a.txt", b"x")})
    assert_generic_500(r, caplog)


def test_unexpected_error_reading_a_scan(client, app_state, monkeypatch, caplog):
    monkeypatch.setattr(app_state.scanner, "get_scan_result", aboom)
    assert_generic_500(client.get("/scan/some-id"), caplog)


def test_unexpected_error_reading_stats(client, app_state, monkeypatch, caplog):
    monkeypatch.setattr(app_state.scanner, "get_statistics", aboom)
    assert_generic_500(client.get("/stats"), caplog)


def test_unexpected_error_completing_an_upload(client, app_state, monkeypatch, caplog):
    uid = client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).json()
    monkeypatch.setattr(app_state.minio, "assemble_upload", boom)
    r = client.post(f"/upload/{uid}/complete", json=[{"PartNumber": 1}])
    assert_generic_500(r, caplog)


def test_storage_outage_during_upload_assembly_is_generic(client, app_state, monkeypatch, caplog):
    uid = client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).json()

    def down(*a, **kw):
        raise ConnectionError(f"HTTPConnectionPool(host='rustfs', port=9000): refused ({SECRET})")
    monkeypatch.setattr(app_state.minio.client, "get_object", down)
    r = client.post(f"/upload/{uid}/complete", json=[{"PartNumber": 1}])
    assert r.status_code == 500 and "rustfs" not in r.text and "9000" not in r.text
    assert_generic_500(r, caplog)


def test_each_failure_gets_its_own_reference(client, app_state, monkeypatch, caplog):
    monkeypatch.setattr(app_state.scanner, "get_statistics", aboom)
    refs = {GENERIC_500.fullmatch(client.get("/stats").json()["detail"]).group(1) for _ in range(3)}
    assert len(refs) == 3


def test_unhandled_error_outside_any_endpoint_handler(app_state, caplog):
    """The catch-all handler covers errors that escape an endpoint's own try/except."""
    async def explode():
        raise RuntimeError(f"escaped: {SECRET}")

    main.app.add_api_route("/__boom", explode, dependencies=[])
    try:
        c = TestClient(main.app, raise_server_exceptions=False)
        r = c.get("/__boom")
    finally:
        main.app.router.routes[:] = [x for x in main.app.router.routes if getattr(x, "path", "") != "/__boom"]
    assert r.status_code == 500
    assert r.json()["detail"].startswith("Internal server error (ref: ")
    assert "hunter2" not in r.text
    assert any("Unhandled error on GET /__boom" in rec.getMessage() and rec.exc_info for rec in caplog.records)


# ------------------------------------------- expected errors stay specific --

def test_client_errors_keep_their_helpful_messages(client, zip_password):
    post = lambda data: client.post("/scan", files={"file": ("a.zip", data)})
    assert post(b"nope").json()["detail"] == "Invalid ZIP file format"
    assert "password" in post(make_zip([("a.txt", b"x")], "other-password-1")).json()["detail"].lower()
    assert "too many files" in post(make_zip([(f"f{i}", b"x") for i in range(1001)], zip_password)).json()["detail"]
    assert client.get("/scan/nope").json()["detail"] == "Scan not found"
    assert client.get("/stats", headers={"X-API-Key": "x" * 20}).json()["detail"] == "Invalid API key"


def test_unrelated_runtime_error_mentioning_password_is_not_reported_as_a_zip_password_problem(
        client, app_state, zip_password, monkeypatch, caplog):
    def other(path):
        raise RuntimeError("could not read the redis password from the secrets store")
    monkeypatch.setattr(app_state.minio, "open_zip", other)
    r = client.post("/scan", files={"file": ("a.zip", make_zip([("a.txt", b"x")], zip_password))})
    assert r.status_code == 500
    assert "Incorrect ZIP password" not in r.text and "redis" not in r.text


def test_unsupported_zip_method_is_a_400_not_a_500(client, app_state, zip_password, monkeypatch, caplog):
    def unsupported(path):
        raise NotImplementedError("That compression method is not supported (secret detail)")
    monkeypatch.setattr(app_state.minio, "open_zip", unsupported)
    r = client.post("/scan", files={"file": ("a.zip", make_zip([("a.txt", b"x")], zip_password))})
    assert r.status_code == 400
    assert r.json()["detail"] == "Unsupported ZIP compression or encryption method"
    assert "secret detail" not in r.text


# ------------------------------------------------- failures inside a scan ---

def test_scan_error_field_hides_scanner_internals_but_logs_them(client, app_state, caplog):
    app_state.clamd.stop()
    body = client.post("/scan/test", files={"file": ("a.txt", b"x")}).json()
    assert body["status"] == "failed" and body["error"] == "Virus scanner unavailable"
    assert not re.search(r"127\.0\.0\.1|Errno|\d{4,5}", body["error"])
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "clamd connection failed" in logged and "127.0.0.1" in logged


def test_scan_timeout_message_is_generic(client, app_state, monkeypatch):
    app_state.clamd.mode = "hang"
    monkeypatch.setattr(app_state.scanner, "timeout", 0.3)
    body = client.post("/scan/test", files={"file": ("a.txt", b"x")}).json()
    assert body["status"] == "failed" and body["error"] == "Virus scanner timed out"


def test_unexpected_failure_inside_a_scan_gets_a_ref_and_a_logged_traceback(
        client, app_state, zip_password, monkeypatch, caplog):
    monkeypatch.setattr(app_state.minio, "store_stream", boom)
    r = client.post("/scan", files={"file": ("a.zip", make_zip([("a.txt", b"x")], zip_password))})
    result = client.get(f"/scan/{r.json()['scan_id']}").json()
    assert result["status"] == "failed"
    ref = re.fullmatch(rf"Internal error while scanning \(ref: ({REF})\)", result["error"]).group(1)
    assert SECRET not in result["error"]
    rec = next(r for r in caplog.records if ref in r.getMessage())
    assert SECRET in rec.getMessage() and rec.exc_info


def test_restart_recovery_message_is_unchanged(client, app_state):
    import asyncio
    from app.models import ScanStatus

    async def seed():
        result = await app_state.scanner.create_scan("stuck", 1)
        result.status = ScanStatus.SCANNING
        await app_state.scanner._save(result)

    asyncio.run(seed())
    asyncio.run(app_state.scanner.recover_interrupted())
    assert "restart" in client.get("/scan/stuck").json()["error"]


# -------------------------------------------------------------- hygiene -----

API_DIR = Path(__file__).resolve().parents[2] / "api"
API_SOURCES = [API_DIR / "main.py", *sorted((API_DIR / "app").glob("*.py"))]


@pytest.mark.parametrize("path", API_SOURCES, ids=lambda p: p.name)
def test_api_code_uses_logging_not_print(path):
    calls = [n.lineno for n in ast.walk(ast.parse(path.read_text()))
             if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "print"]
    assert not calls, f"print() at lines {calls}: use the logging module"


@pytest.mark.parametrize("path", API_SOURCES, ids=lambda p: p.name)
def test_api_code_never_puts_exception_text_in_a_response(path):
    """No `detail=str(...)` / `detail=f"...{e}..."`, and no `.error = str(...)`."""
    bad = []
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.keyword) and node.arg == "detail":
            src = ast.unparse(node.value)
            if re.search(r"\bstr\((e|exc|err)\b|\{(e|exc|err)\b", src):
                bad.append((node.value.lineno, src))
        if isinstance(node, ast.Assign) and any(getattr(t, "attr", "") == "error" for t in node.targets):
            src = ast.unparse(node.value)
            if re.search(r"\bstr\(|\{", src):
                bad.append((node.lineno, src))
    # ZipLimitError / UploadError messages are written by us, never raw library text
    bad = [b for b in bad if b[1] != "str(e)" or path.name != "main.py"]
    assert not bad, f"possible exception text in a response: {bad}"
