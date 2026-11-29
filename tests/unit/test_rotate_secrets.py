"""scripts/rotate_secrets.py: consistent, private, never-printing secret management.
All tests run in temp directories; the real .env files are never read."""
import importlib.util
import json
import os
import re
import stat
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("rotate_secrets", REPO / "scripts" / "rotate_secrets.py")
rs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rs)

EXAMPLE_ROOT = """# Copy to .env and fill in.
API_KEY=
ZIP_PASSWORD=
STORAGE_ACCESS_KEY=
STORAGE_SECRET_KEY=
S3_BIND=127.0.0.1
MINIO_EXTERNAL_ENDPOINT=http://localhost:9020
"""
EXAMPLE_FRONT = """# Copy to .env; API_KEY and ZIP_PASSWORD must match the backend.
FLASK_SECRET_KEY=
API_URL=http://localhost:8000
API_KEY=
ZIP_PASSWORD=
UPLOAD_FOLDER=/tmp/uploads
MAX_CONTENT_LENGTH=209715200
# FLASK_DEBUG=1
"""
STRONG = {k: f"{k.lower()}-" + "x" * 20 for k in rs.ALL_KEYS}      # distinct, strong, not real secrets


def make_root(tmp_path, root_env=None, front_env=None, mode=0o600):
    """A fake project: example templates always, real files only when given."""
    (tmp_path / "frontend").mkdir()
    (tmp_path / ".env.example").write_text(EXAMPLE_ROOT)
    (tmp_path / "frontend" / ".env.example").write_text(EXAMPLE_FRONT)
    for rel, text in ((".env", root_env), ("frontend/.env", front_env)):
        if text is not None:
            (tmp_path / rel).write_text(text)
            (tmp_path / rel).chmod(mode)
    return tmp_path


def healthy(tmp_path, **override):
    tmp_path.mkdir(parents=True, exist_ok=True)
    values = {**STRONG, **override}
    root = "".join(f"{k}={values[k]}\n" for k in rs.FILE_KEYS[".env"]) + "S3_BIND=0.0.0.0\n"
    front = "".join(f"{k}={values[k]}\n" for k in rs.FILE_KEYS["frontend/.env"]) + "API_URL=http://api:8000\n"
    return make_root(tmp_path, root, front)


def env_of(root, rel):
    return rs.parse_env((root / rel).read_text())


# ------------------------------------------------------------- text handling --

def test_parse_env_ignores_comments_and_keeps_equals_in_values():
    assert rs.parse_env("# c\n\nA=1\nB = two=2 \n#C=3\n") == {"A": "1", "B": "two=2"}


def test_set_values_replaces_in_place_and_keeps_everything_else():
    text = "# top comment\nA=old\n\n# note\nB=keep\nA_OTHER=x\n"
    out = rs.set_values(text, {"A": "new", "C": "added"})
    assert out == "# top comment\nA=new\n\n# note\nB=keep\nA_OTHER=x\nC=added\n"


def test_set_values_never_duplicates_a_key():
    out = rs.set_values("A=1\nB=2\n", {"A": "9"})
    assert out.count("A=") == 1 and "A=9" in out


def test_commented_out_keys_are_not_treated_as_set():
    out = rs.set_values("# FLASK_DEBUG=1\n", {"FLASK_DEBUG": "0"})
    assert out == "# FLASK_DEBUG=1\nFLASK_DEBUG=0\n"


# ------------------------------------------------------------------ planning --

def test_fresh_install_builds_both_files_from_the_templates(tmp_path):
    root = make_root(tmp_path)
    texts, changes, chosen = rs.plan(root, only_missing=True)
    rs.apply_plan(root, texts, backup=False)
    r, f = env_of(root, ".env"), env_of(root, "frontend/.env")
    assert all(r[k] for k in rs.FILE_KEYS[".env"]) and all(f[k] for k in rs.FILE_KEYS["frontend/.env"])
    assert (r["API_KEY"], r["ZIP_PASSWORD"]) == (f["API_KEY"], f["ZIP_PASSWORD"])     # shared values match
    # non-secret settings and comments come straight from the templates
    assert r["S3_BIND"] == "127.0.0.1" and f["API_URL"] == "http://localhost:8000"
    assert "# FLASK_DEBUG=1" in (root / "frontend/.env").read_text()


def test_rotation_changes_every_secret_and_keeps_shared_ones_identical(tmp_path):
    root = healthy(tmp_path)
    before = {**env_of(root, ".env"), **env_of(root, "frontend/.env")}
    texts, changes, chosen = rs.plan(root, only_missing=False)
    rs.apply_plan(root, texts, backup=False)
    r, f = env_of(root, ".env"), env_of(root, "frontend/.env")
    for key in rs.ALL_KEYS:
        assert chosen[key] != before[key], f"{key} was not rotated"
    assert (r["API_KEY"], r["ZIP_PASSWORD"]) == (f["API_KEY"], f["ZIP_PASSWORD"])
    assert (r["S3_BIND"], f["API_URL"]) == ("0.0.0.0", "http://api:8000")       # settings preserved
    assert len({chosen[k] for k in rs.ALL_KEYS}) == len(rs.ALL_KEYS)            # all five distinct


def test_generated_secrets_are_strong_and_shell_safe(tmp_path):
    for _ in range(50):
        for key in rs.ALL_KEYS:
            value = rs.new_secret(key)
            assert len(value) >= rs.MIN_LENGTH and re.fullmatch(r"[A-Za-z0-9_-]+", value)


def test_only_missing_keeps_usable_secrets_and_fills_blanks(tmp_path):
    root = make_root(tmp_path, "API_KEY=" + STRONG["API_KEY"] + "\nZIP_PASSWORD=\n", "FLASK_SECRET_KEY=\n")
    texts, changes, chosen = rs.plan(root, only_missing=True)
    rs.apply_plan(root, texts, backup=False)
    assert env_of(root, ".env")["API_KEY"] == STRONG["API_KEY"]                  # untouched
    assert env_of(root, "frontend/.env")["API_KEY"] == STRONG["API_KEY"]         # propagated to the frontend
    assert len(env_of(root, ".env")["ZIP_PASSWORD"]) >= rs.MIN_LENGTH            # filled


@pytest.mark.parametrize("weak", ["your-secret-api-key", "minioadmin", "short", "INFECTED?", ""])
def test_only_missing_replaces_weak_defaults_and_short_values(tmp_path, weak):
    root = healthy(tmp_path)
    (root / ".env").write_text(rs.set_values((root / ".env").read_text(), {"API_KEY": weak}))
    (root / "frontend/.env").write_text(rs.set_values((root / "frontend/.env").read_text(), {"API_KEY": weak}))
    texts, _, chosen = rs.plan(root, only_missing=True)
    assert chosen["API_KEY"] not in (weak, "") and len(chosen["API_KEY"]) >= rs.MIN_LENGTH
    assert chosen["ZIP_PASSWORD"] == STRONG["ZIP_PASSWORD"]                      # the rest is left alone


def test_only_missing_on_healthy_files_plans_no_changes(tmp_path):
    root = healthy(tmp_path)
    _, changes, _ = rs.plan(root, only_missing=True)
    assert changes == []


# ------------------------------------------------------------------- writing --

def test_files_are_written_private_with_no_temp_files_left(tmp_path):
    root = make_root(tmp_path)
    texts, _, _ = rs.plan(root, only_missing=True)
    rs.apply_plan(root, texts, backup=False)
    for rel in (".env", "frontend/.env"):
        assert stat.S_IMODE((root / rel).stat().st_mode) == 0o600
    assert not [p for p in root.rglob(".*tmp*")]


def test_backups_hold_the_old_content_privately(tmp_path):
    root = healthy(tmp_path)
    old = (root / ".env").read_text()
    texts, _, _ = rs.plan(root, only_missing=False)
    backups = rs.apply_plan(root, texts, backup=True)
    assert len(backups) == 2                                  # one per file
    assert (root / ".env.bak").read_text() == old
    assert (root / "frontend" / ".env.bak").exists()
    assert all(stat.S_IMODE(b.stat().st_mode) == 0o600 for b in backups)
    assert (root / ".env").read_text() != old


def test_no_backup_option_leaves_no_copies(tmp_path):
    root = healthy(tmp_path)
    texts, _, _ = rs.plan(root, only_missing=False)
    assert rs.apply_plan(root, texts, backup=False) == []
    assert not list(root.rglob("*.bak"))


# ------------------------------------------------------------------ checking --

def test_healthy_files_pass_the_check(tmp_path):
    assert rs.check(healthy(tmp_path)) == []


def test_check_reports_a_missing_file(tmp_path):
    root = make_root(tmp_path, root_env=None, front_env=None)
    assert any(".env: missing" in p for p in rs.check(root))


@pytest.mark.parametrize("bad,expect", [
    ("", "missing or empty"), ("minioadmin", "well-known default"),
    ("your-secret-api-key", "well-known default"), ("tooshort", "shorter than"),
])
def test_check_reports_empty_default_and_short_secrets(tmp_path, bad, expect):
    root = healthy(tmp_path, STORAGE_SECRET_KEY=bad)
    problems = rs.check(root)
    assert any("STORAGE_SECRET_KEY" in p and expect in p for p in problems), problems


def test_check_reports_shared_secrets_that_differ_between_files(tmp_path):
    root = healthy(tmp_path)
    (root / "frontend/.env").write_text(rs.set_values((root / "frontend/.env").read_text(),
                                                      {"API_KEY": "a-different-but-strong-key-1"}))
    assert any("API_KEY differs between" in p for p in rs.check(root))


def test_check_reports_distinct_secrets_that_share_a_value(tmp_path):
    root = healthy(tmp_path, STORAGE_SECRET_KEY=STRONG["FLASK_SECRET_KEY"])
    assert any("same value as" in p for p in rs.check(root))


def test_check_does_not_flag_the_legitimately_shared_values_as_duplicates(tmp_path):
    assert not any("same value" in p for p in rs.check(healthy(tmp_path)))


def test_check_flags_world_readable_files(tmp_path):
    root = healthy(tmp_path)
    (root / ".env").chmod(0o644)
    assert any("readable by group/others" in p for p in rs.check(root))


def test_check_messages_never_contain_secret_values(tmp_path):
    root = healthy(tmp_path, STORAGE_SECRET_KEY="minioadmin", ZIP_PASSWORD="tiny-pw")
    (root / ".env").chmod(0o644)
    blob = "\n".join(rs.check(root))
    for value in ("minioadmin", "tiny-pw", *STRONG.values()):
        assert value not in blob


def test_minimum_length_matches_the_apis_own_startup_validation():
    config = (REPO / "api" / "app" / "config.py").read_text()
    assert f"len(v) < {rs.MIN_LENGTH}" in config


# -------------------------------------------------------------- command line --

def secret_values(root):
    """The actual secrets in the files (not the non-secret settings next to them)."""
    return [env_of(root, rel)[key] for rel, keys in rs.FILE_KEYS.items() for key in keys]


def test_dry_run_writes_nothing_and_prints_no_secrets(tmp_path, capsys):
    root = healthy(tmp_path)
    snapshot = {rel: (root / rel).read_text() for rel in rs.FILE_KEYS}
    assert rs.main(["--dry-run"], root=root) == 0
    out = capsys.readouterr().out
    assert {rel: (root / rel).read_text() for rel in rs.FILE_KEYS} == snapshot
    assert "dry run" in out and "->" in out
    assert not any(v in out for v in secret_values(root))
    assert not list(root.rglob("*.bak"))


def test_rotation_refuses_to_run_non_interactively_without_yes(tmp_path, capsys):
    root = healthy(tmp_path)
    before = (root / ".env").read_text()
    assert rs.main([], root=root) == 2                       # pytest's stdin is not a terminal
    assert "--yes" in capsys.readouterr().err
    assert (root / ".env").read_text() == before


def test_rotation_with_yes_rewrites_both_files_consistently_and_prints_no_secrets(tmp_path, capsys):
    root = healthy(tmp_path)
    old_values = secret_values(root)
    assert rs.main(["--yes"], root=root) == 0
    out = capsys.readouterr().out
    assert rs.check(root) == []
    new_values = secret_values(root)
    assert not set(old_values) & set(new_values)             # nothing survived
    assert not any(v in out for v in old_values + new_values), "a secret was printed"
    assert "Not applied to the running stack" in out
    assert (root / ".env.bak").exists()                      # backup by default


def test_only_missing_on_healthy_files_changes_nothing(tmp_path, capsys):
    root = healthy(tmp_path)
    snapshot = {rel: (root / rel).read_text() for rel in rs.FILE_KEYS}
    assert rs.main(["--only-missing"], root=root) == 0
    assert "Nothing to change" in capsys.readouterr().out
    assert {rel: (root / rel).read_text() for rel in rs.FILE_KEYS} == snapshot


def test_only_missing_creates_a_working_setup_from_nothing(tmp_path, capsys):
    root = make_root(tmp_path)
    assert rs.main(["--only-missing"], root=root) == 0
    assert rs.check(root) == []


def test_check_command_exit_codes(tmp_path, capsys):
    good = healthy(tmp_path / "good")
    assert rs.main(["--check"], root=good) == 0
    (tmp_path / "bad").mkdir()
    bad = make_root(tmp_path / "bad")                          # templates only: no real files yet
    assert rs.main(["--check"], root=bad) == 1
    assert "PROBLEM" in capsys.readouterr().out


# ------------------------------------------------- apply + verification -------

class Recorder:
    def __init__(self, frontend_present=True, fail_on=None):
        self.calls, self.frontend_present, self.fail_on = [], frontend_present, fail_on

    def __call__(self, cmd, cwd):
        self.calls.append((" ".join(cmd), Path(cwd).name))
        if cmd[:2] == ["docker", "ps"]:
            return types.SimpleNamespace(returncode=0, stdout="abc123\n" if self.frontend_present else "", stderr="")
        if self.fail_on and self.fail_on in " ".join(cmd):
            return types.SimpleNamespace(returncode=1, stdout="", stderr="boom: cannot recreate")
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")


def fake_http(accepted_key, stats=None):
    def request(method, url, headers=None, data=None, timeout=15):
        if url.endswith("/stats"):
            ok = (headers or {}).get("X-API-Key") == accepted_key
            return (200, json.dumps(stats or {"clamd_status": True}).encode()) if ok else (403, b"{}")
        return 200, json.dumps({"status": "error", "message": "Scan not found"}).encode()   # frontend poll
    return request


def run_apply(root, recorder, request_for):
    new_key_holder = {}

    def request(method, url, headers=None, data=None, timeout=15):
        new_key_holder.setdefault("key", env_of(root, ".env")["API_KEY"])
        return request_for(new_key_holder["key"])(method, url, headers, data, timeout)
    return rs.main(["--yes", "--apply"], root=root, runner=recorder, request=request, sleep=lambda s: None)


def test_apply_recreates_api_storage_and_frontend_then_verifies(tmp_path, capsys):
    root, rec = healthy(tmp_path), Recorder()
    assert run_apply(root, rec, lambda key: fake_http(key)) == 0
    cmds = [c for c, _ in rec.calls if "force-recreate" in c]
    assert "api rustfs" in cmds[0] and "--no-deps" in cmds[0]
    assert "redis" not in cmds[0] and "clamav" not in cmds[0]            # they hold no secrets
    assert len(cmds) == 2 and any(name == "frontend" for _, name in rec.calls)    # api+rustfs, then frontend
    out = capsys.readouterr().out
    assert "API accepts the new API key" in out and "API rejects the old API key" in out
    assert "frontend authenticates to the API with the new key" in out


def test_apply_skips_the_frontend_when_it_is_not_running(tmp_path, capsys):
    root, rec = healthy(tmp_path), Recorder(frontend_present=False)
    assert run_apply(root, rec, lambda key: fake_http(key)) == 0
    assert not any(name == "frontend" for _, name in rec.calls)
    assert "frontend authenticates" not in capsys.readouterr().out


def test_apply_fails_when_the_old_key_is_still_accepted(tmp_path, capsys):
    root, rec = healthy(tmp_path), Recorder()
    accept_everything = lambda key: (lambda method, url, headers=None, data=None, timeout=15:
                                     (200, json.dumps({"clamd_status": True}).encode()))
    assert run_apply(root, rec, accept_everything) == 1
    assert "FAIL" in capsys.readouterr().out


def test_apply_reports_a_restart_failure_but_keeps_the_new_files(tmp_path, capsys):
    root, rec = healthy(tmp_path), Recorder(fail_on="force-recreate")
    old = (root / ".env").read_text()
    assert run_apply(root, rec, lambda key: fake_http(key)) == 1
    err = capsys.readouterr().err
    assert "could not restart" in err and "make up" in err
    assert (root / ".env").read_text() != old                              # files are updated
    assert not any(v in err for v in secret_values(root))


def test_verify_times_out_with_a_clear_failure():
    never = lambda *a, **k: (503, b"")
    results = rs.verify("http://x", "newkey", "oldkey", request=never, sleep=lambda s: None, tries=3)
    assert results == [(False, "API did not become reachable with the new key")]


def test_verify_detects_a_frontend_still_using_the_old_key():
    def request(method, url, headers=None, data=None, timeout=15):
        if url.endswith("/stats"):
            return (200, b'{"clamd_status": true}') if headers["X-API-Key"] == "new" else (403, b"{}")
        return 200, json.dumps({"status": "error", "message": "Invalid API key"}).encode()
    results = rs.verify("http://api", "new", "old", "http://fe", request, lambda s: None)
    assert (False, "frontend cannot authenticate to the API (Invalid API key)") in results
