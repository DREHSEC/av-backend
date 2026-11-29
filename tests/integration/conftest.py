"""Integration tests run against a RUNNING stack (docker compose up -d) with
real ClamAV. Everything skips cleanly if the API is not reachable."""
import os
import sys
import time
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))   # stackkit, zipkit

from stackkit import API_KEY, API_URL, ZIP_PASSWORD  # noqa: E402


def pytest_collection_modifyitems(config, items):
    skip_destructive = pytest.mark.skip(reason="set AV_TEST_DESTRUCTIVE=1 to stop/start containers")
    for item in items:
        if "destructive" in item.keywords and os.getenv("AV_TEST_DESTRUCTIVE") != "1":
            item.add_marker(skip_destructive)


@pytest.fixture(scope="session", autouse=True)
def _stack_available():
    if not (API_KEY and ZIP_PASSWORD):
        pytest.skip("API_KEY / ZIP_PASSWORD not set and no .env found")
    try:
        requests.get(f"{API_URL}/docs", timeout=3)
    except requests.RequestException:
        pytest.skip(f"API not reachable at {API_URL} (docker compose up -d)")


class _PatientSession(requests.Session):
    """Waits and retries on 429, so the suite never fails just because it ran
    several times within one rate-limit window."""

    def request(self, *args, **kwargs):
        for _ in range(4):
            response = super().request(*args, **kwargs)
            if response.status_code != 429:
                return response
            time.sleep(min(int(response.headers.get("Retry-After", "1")), 65))
        return response


@pytest.fixture(scope="session")
def api():
    session = _PatientSession()
    session.headers["X-API-Key"] = API_KEY
    session.base = API_URL
    return session


@pytest.fixture(scope="session")
def zip_password():
    return ZIP_PASSWORD
