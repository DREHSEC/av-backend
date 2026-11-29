"""INSTREAM client behaviour against the fake clamd."""
import asyncio

import pytest

from app.scanner import ScanError
from zipkit import EICAR


def scan(app_state, data):
    return asyncio.run(app_state.scanner.scan_stream(data))


def test_clean_payload(app_state):
    assert scan(app_state, b"hello world") == (False, None)


def test_eicar_is_detected_with_threat_name(app_state):
    assert scan(app_state, EICAR) == (True, "Eicar-Signature")


def test_large_payload_is_framed_in_chunks_and_arrives_intact(app_state, clamd):
    payload = bytes(range(256)) * 2000          # ~500 KB -> many 64 KB chunks
    scan(app_state, payload)
    assert clamd.received[-1] == payload


def test_empty_payload(app_state):
    assert scan(app_state, b"") == (False, None)


def test_clamd_error_reply_raises_instead_of_reporting_clean_or_infected(app_state, clamd):
    clamd.mode = "error"
    with pytest.raises(ScanError, match="ERROR"):
        scan(app_state, b"anything")


def test_clamd_down_raises_scan_error(app_state, clamd):
    clamd.stop()
    with pytest.raises(ScanError, match="connection failed"):
        scan(app_state, b"anything")


def test_clamd_timeout_raises_scan_error(app_state, clamd, monkeypatch):
    clamd.mode = "hang"
    monkeypatch.setattr(app_state.scanner, "timeout", 0.5)
    with pytest.raises(ScanError, match="timed out"):
        scan(app_state, b"anything")


def test_ping(app_state, clamd):
    assert asyncio.run(app_state.scanner.ping()) is True
    clamd.stop()
    assert asyncio.run(app_state.scanner.ping()) is False


def test_version_reports_signature_date(app_state):
    info = asyncio.run(app_state.scanner.clamd_version())
    assert info["clamd_version"] == "ClamAV 1.5.5"
    assert info["signature_version"] == 28194
    assert info["signatures_updated"].startswith("2026-11-25")
    assert info["signatures_age_hours"] >= 0


def test_version_is_none_when_clamd_down(app_state, clamd):
    clamd.stop()
    assert asyncio.run(app_state.scanner.clamd_version()) is None


def test_eicar_script_writes_the_same_string_the_tests_use(tmp_path):
    """scripts/write_eicar.py (used by `make eicar`) must stay identical to zipkit.EICAR."""
    import importlib.util
    from pathlib import Path
    script = Path(__file__).resolve().parents[2] / "scripts" / "write_eicar.py"
    source = script.read_text()
    ns = {"__file__": str(tmp_path / "scripts" / "write_eicar.py")}
    (tmp_path / "scripts").mkdir()
    (tmp_path / "tests").mkdir()
    exec(compile(source, str(script), "exec"), ns)
    assert (tmp_path / "tests" / "eicar.txt").read_bytes() == EICAR
