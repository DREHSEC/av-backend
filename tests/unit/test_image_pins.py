"""Every container image must be pinned to a version and a digest (scripts/image_pins.py)."""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("image_pins", ROOT / "scripts" / "image_pins.py")
pins = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pins)

D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64


# ------------------------------------------------ the repo itself -----------

def test_repo_has_the_expected_image_references():
    names = {r["name"] for r in pins.all_references()}
    assert {"redis", "rustfs/rustfs", "clamav/clamav-debian", "python"} <= names
    assert len(pins.all_references()) >= 5     # not vacuous: compose (3) + two Dockerfiles


@pytest.mark.parametrize("ref", pins.all_references(), ids=lambda r: f"{r['file']}:{r['name']}")
def test_every_image_is_pinned_to_a_version_and_a_digest(ref):
    assert pins.problem(ref) == "", (
        f"{ref['file']}:{ref['line']} {ref['name']}:{ref['tag']} is not pinned "
        f"({pins.problem(ref)}). Use name:version@sha256:digest (see scripts/image_pins.py)")


def test_no_image_reference_uses_a_floating_tag():
    for ref in pins.all_references():
        assert ref["tag"] not in (None, "latest", "alpine", "slim", "stable"), ref


# ------------------------------------------------ parsing -------------------

def test_parses_compose_and_dockerfile_styles():
    text = f"""
services:
  a:
    image: redis:8.12.0-alpine@{D1}   # comment
FROM python:3.11.18-slim@{D2}
FROM --platform=linux/amd64 node:20
"""
    refs = list(pins.find_references(text, "x"))
    assert [(r["name"], r["tag"], r["digest"]) for r in refs] == [
        ("redis", "8.12.0-alpine", D1), ("python", "3.11.18-slim", D2), ("node", "20", None)]
    assert refs[0]["line"] == 4


@pytest.mark.parametrize("quote", ['"', "'"])
def test_quoted_yaml_values_are_still_checked(quote):
    """A quoted image must not slip past the guard (pinned or not)."""
    pinned = list(pins.find_references(f"    image: {quote}redis:8@{D1}{quote}"))
    loose = list(pins.find_references(f"    image: {quote}redis:8{quote}"))
    assert [(r["name"], r["tag"], r["digest"]) for r in pinned] == [("redis", "8", D1)]
    assert [(r["name"], r["tag"], r["digest"]) for r in loose] == [("redis", "8", None)]
    assert pins.problem(loose[0]) == "no @sha256 digest"


def test_variables_and_build_stages_are_skipped():
    text = "    image: ${REGISTRY}/app:1.0\nFROM base AS build\nFROM ${PY_IMAGE}\n"
    refs = list(pins.find_references(text))
    assert [r["name"] for r in refs] == ["base"]      # a stage name, flagged as unpinned below


@pytest.mark.parametrize("ref,expected", [
    ({"tag": "1.0.7", "digest": D1}, ""),
    ({"tag": "latest", "digest": D1}, "no version tag (or :latest)"),
    ({"tag": None, "digest": D1}, "no version tag (or :latest)"),
    ({"tag": "1.0.7", "digest": None}, "no @sha256 digest"),
])
def test_problem_detection(ref, expected):
    assert pins.problem(ref) == expected


def test_digest_must_be_a_full_sha256():
    refs = list(pins.find_references("image: redis:8@sha256:abc123"))
    assert refs == []                                  # malformed digest is not accepted as a pin


# ------------------------------------------------ drift detection -----------

def run_check(monkeypatch, capsys, refs, current, *args):
    monkeypatch.setattr(pins, "all_references", lambda: refs)
    monkeypatch.setattr(pins, "registry_digest", current)
    code = pins.main(list(args))
    return code, capsys.readouterr().out


REF = {"file": "f", "line": 1, "name": "redis", "tag": "8", "digest": D1}


def test_online_check_passes_when_the_tag_still_points_at_the_pin(monkeypatch, capsys):
    code, out = run_check(monkeypatch, capsys, [REF], lambda n, t: D1, "--online")
    assert code == 0 and "current" in out


def test_online_check_reports_drift_when_a_tag_was_rebuilt(monkeypatch, capsys):
    code, out = run_check(monkeypatch, capsys, [REF], lambda n, t: D2, "--online")
    assert code == 1 and "DRIFT" in out and D1 in out and D2 in out


def test_online_check_reports_a_deleted_tag(monkeypatch, capsys):
    code, out = run_check(monkeypatch, capsys, [REF], lambda n, t: None, "--online")
    assert code == 1 and "MISSING" in out


def test_online_check_fails_loudly_when_the_registry_is_unreachable(monkeypatch, capsys):
    def down(n, t):
        raise OSError("network is unreachable")
    code, out = run_check(monkeypatch, capsys, [REF], down, "--online")
    assert code == 1 and "UNKNOWN" in out               # never silently "ok"


def test_offline_check_never_touches_the_network(monkeypatch, capsys):
    def forbidden(n, t):
        raise AssertionError("offline mode must not query the registry")
    code, _ = run_check(monkeypatch, capsys, [REF], forbidden)
    assert code == 0


def test_unpinned_reference_fails_the_offline_check(monkeypatch, capsys):
    code, out = run_check(monkeypatch, capsys, [{**REF, "digest": None}], lambda n, t: D1)
    assert code == 1 and "UNPINNED" in out


def test_hub_repo_naming():
    assert pins._hub_repo("redis") == "library/redis"
    assert pins._hub_repo("rustfs/rustfs") == "rustfs/rustfs"
    assert pins._hub_repo("docker.io/library/python") == "library/python"
