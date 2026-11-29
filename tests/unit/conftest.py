"""In-process test harness: the real FastAPI app, real pyzipper and real
INSTREAM client code, talking to a fake clamd, fake Redis and fake S3."""
import asyncio
import os
import sys
import tempfile
import types
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TESTS_DIR))                      # zipkit
sys.path.insert(0, str(TESTS_DIR.parent / "api"))       # main, app.*

from fakekit import (  # noqa: E402
    API_KEY, ZIP_PASSWORD, FakeClamd, FakeMinio, FakeRedis,
)

# The app reads its settings at import time. Set them only for that moment and
# restore afterwards so they never leak into the integration tests.
_saved_environ = dict(os.environ)
os.environ.update({
    "API_KEY": API_KEY,
    "EXPECTED_ZIP_PASSWORD": ZIP_PASSWORD,
    "MINIO_HOST": "fake:9000",
    "MINIO_EXTERNAL_ENDPOINT": "http://localhost:9020",
    "MINIO_ACCESS_KEY": "unit-test-access",
    "MINIO_SECRET_KEY": "unit-test-secret-key",
    "REDIS_HOST": "fake",
    "WORK_DIR": tempfile.mkdtemp(prefix="av-work-"),
})


# ------------------------------------------------------- app under test ----

# Patch the I/O layers *before* importing the application. The app reads
# ".env" from the working directory, so import it from an empty directory to
# keep the tests independent of any developer's real secrets.
_cwd = os.getcwd()
os.chdir(tempfile.mkdtemp(prefix="av-unit-"))
import app.storage as storage_mod  # noqa: E402
import app.scanner as scanner_mod  # noqa: E402

storage_mod.Minio = FakeMinio
scanner_mod.aioredis = types.SimpleNamespace(Redis=FakeRedis)

import main  # noqa: E402
os.chdir(_cwd)
os.environ.clear()
os.environ.update(_saved_environ)
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture(scope="session")
def clamd_server():
    server = FakeClamd()
    server.start()
    yield server
    server.shutdown()


@pytest.fixture
def clamd(clamd_server):
    clamd_server.mode = "normal"
    clamd_server.received.clear()
    clamd_server.bytes_received = 0
    if clamd_server._server is None:  # a previous test stopped it
        clamd_server._server = asyncio.run_coroutine_threadsafe(
            asyncio.start_server(clamd_server._handle, "127.0.0.1", clamd_server.port),
            clamd_server._loop).result(5)
    yield clamd_server
    clamd_server.mode = "normal"


@pytest.fixture
def app_state(clamd, monkeypatch):
    """Fresh Redis/S3 state and the scanner pointed at the fake clamd."""
    scanner, minio = main.scanner, main.minio_client
    scanner.redis = FakeRedis()
    minio.client.objects.clear()
    work_dir = minio.settings.work_dir
    for name in os.listdir(work_dir):
        os.unlink(os.path.join(work_dir, name))
    monkeypatch.setattr(scanner, "clamd_host", "127.0.0.1")
    monkeypatch.setattr(scanner, "clamd_port", clamd.port)
    monkeypatch.setattr(scanner, "timeout", 10)
    yield types.SimpleNamespace(scanner=scanner, minio=minio, settings=minio.settings,
                                work_dir=work_dir, clamd=clamd)
    # every request must clean up its temp files, whatever the outcome
    assert os.listdir(work_dir) == [], f"leaked temp files: {os.listdir(work_dir)}"


@pytest.fixture
def client(app_state):
    return TestClient(main.app, headers={"X-API-Key": API_KEY})


@pytest.fixture
def anon_client(app_state):
    return TestClient(main.app)


@pytest.fixture
def zip_password():
    return ZIP_PASSWORD
