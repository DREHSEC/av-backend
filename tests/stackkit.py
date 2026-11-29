"""Shared by the integration tests (a plain module: conftest can't be imported).

Config (env vars win, otherwise the repo's .env is read):
  AV_API_URL      default http://localhost:8000
  AV_FRONTEND_URL default http://localhost:5000
  API_KEY, ZIP_PASSWORD
"""
import os
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

API_URL = os.getenv("AV_API_URL", "http://localhost:8000").rstrip("/")
FRONTEND_URL = os.getenv("AV_FRONTEND_URL", "http://localhost:5000").rstrip("/")


def _dotenv(path: Path) -> dict:
    values = {}
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip()
    return values


_env = _dotenv(ROOT / ".env")
API_KEY = os.getenv("API_KEY") or _env.get("API_KEY")
ZIP_PASSWORD = os.getenv("ZIP_PASSWORD") or _env.get("ZIP_PASSWORD")




def wait_for_scan(api, scan_id, timeout=60):
    """Poll until the scan leaves pending/scanning."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        body = api.get(f"{api.base}/scan/{scan_id}").json()
        if body["status"] in ("completed", "failed"):
            return body
        time.sleep(0.5)
    raise AssertionError(f"scan {scan_id} still running after {timeout}s: {body}")
