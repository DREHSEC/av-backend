#!/usr/bin/env python3
"""Create, check and rotate the local secrets in .env and frontend/.env consistently.

    python3 scripts/rotate_secrets.py --only-missing   # first-time setup: fill blanks, change nothing else
    python3 scripts/rotate_secrets.py --check          # validate the files, change nothing
    python3 scripts/rotate_secrets.py --dry-run        # show what a rotation would change
    python3 scripts/rotate_secrets.py --yes --apply    # rotate everything, recreate the services, verify

Five secrets live in two files. API_KEY and ZIP_PASSWORD must be IDENTICAL in both (the frontend
talks to the API with them); the others belong to one file each:

    .env           API_KEY  ZIP_PASSWORD  STORAGE_ACCESS_KEY  STORAGE_SECRET_KEY
    frontend/.env  API_KEY  ZIP_PASSWORD  FLASK_SECRET_KEY

Secret values are never printed (only a short SHA-256 fingerprint, to show that something changed).
Other settings and comments in the files are preserved. Files are written atomically with mode 600.
Standard library only.
"""
import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MIN_LENGTH = 12                                   # matches the API's own startup validation
KNOWN_WEAK = {"your-secret-api-key", "minioadmin", "infected?", "supersecretkey", "changeme",
              "changeme_with_random_secure_key", "password", "secret", "rustfsadmin"}

ROOT_ENV, FRONTEND_ENV = ".env", "frontend/.env"
FILE_KEYS = {
    ROOT_ENV: ["API_KEY", "ZIP_PASSWORD", "STORAGE_ACCESS_KEY", "STORAGE_SECRET_KEY"],
    FRONTEND_ENV: ["FLASK_SECRET_KEY", "API_KEY", "ZIP_PASSWORD"],
}
SHARED = ["API_KEY", "ZIP_PASSWORD"]              # must match across both files
BYTES = {"API_KEY": 32, "ZIP_PASSWORD": 24, "STORAGE_ACCESS_KEY": 12,
         "STORAGE_SECRET_KEY": 32, "FLASK_SECRET_KEY": 32}
ALL_KEYS = list(BYTES)


# ---- .env text handling ----------------------------------------------------

def parse_env(text: str) -> dict:
    """KEY=VALUE lines -> dict (comments and blank lines ignored, later lines win)."""
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def set_values(text: str, updates: dict) -> str:
    """Replace KEY=... lines in place (keeping comments and every other line); append missing keys."""
    pending, out = dict(updates), []
    for line in text.splitlines():
        stripped = line.strip()
        key = stripped.split("=", 1)[0].strip() if "=" in stripped and not stripped.startswith("#") else None
        if key in pending:
            out.append(f"{key}={pending.pop(key)}")
        else:
            out.append(line)
    out += [f"{key}={value}" for key, value in pending.items()]
    return "\n".join(out).rstrip("\n") + "\n"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:8] if value else "--------"


def new_secret(key: str) -> str:
    return secrets.token_urlsafe(BYTES[key])


def write_private(path: Path, text: str):
    """Atomic write, owner-only (0600) from the first byte."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def read_text(root: Path, rel: str) -> str:
    """Current file, or the .example template when it does not exist yet."""
    path = root / rel
    if path.exists():
        return path.read_text()
    example = root / f"{rel}.example"
    return example.read_text() if example.exists() else ""


# ---- checking -----------------------------------------------------------------

def check(root: Path = ROOT) -> list:
    """Return a list of problems (empty = healthy). Never includes secret values."""
    problems, loaded = [], {}
    for rel, keys in FILE_KEYS.items():
        path = root / rel
        if not path.exists():
            problems.append(f"{rel}: missing (run: make secrets)")
            continue
        if path.stat().st_mode & 0o077:
            problems.append(f"{rel}: readable by group/others (chmod 600 {rel})")
        values = parse_env(path.read_text())
        loaded[rel] = values
        for key in keys:
            value = values.get(key, "")
            if not value:
                problems.append(f"{rel}: {key} is missing or empty")
            elif value.lower() in KNOWN_WEAK:
                problems.append(f"{rel}: {key} is a well-known default value")
            elif len(value) < MIN_LENGTH:
                problems.append(f"{rel}: {key} is shorter than {MIN_LENGTH} characters")
    if len(loaded) == 2:
        for key in SHARED:
            a, b = loaded[ROOT_ENV].get(key, ""), loaded[FRONTEND_ENV].get(key, "")
            if a and b and a != b:
                problems.append(f"{key} differs between {ROOT_ENV} and {FRONTEND_ENV} (the frontend would be rejected)")
    # Distinct secrets must not share a value (the shared keys are legitimately equal across files).
    distinct = [(ROOT_ENV, k) for k in FILE_KEYS[ROOT_ENV]] + \
               [(FRONTEND_ENV, k) for k in FILE_KEYS[FRONTEND_ENV] if k not in SHARED]
    seen = {}
    for rel, key in distinct:
        value = loaded.get(rel, {}).get(key, "")
        if value:
            if value in seen:
                problems.append(f"{rel}:{key} has the same value as {seen[value]}")
            seen.setdefault(value, f"{rel}:{key}")
    return problems


# ---- planning a rotation -----------------------------------------------------------

def plan(root: Path, only_missing: bool):
    """Decide new values. Returns (new_text_by_file, changes) where changes = [(file, key, old_fp, new_fp)]."""
    texts = {rel: read_text(root, rel) for rel in FILE_KEYS}
    current = {rel: parse_env(text) for rel, text in texts.items()}

    def existing(key):
        for rel in (ROOT_ENV, FRONTEND_ENV):
            if current[rel].get(key):
                return current[rel][key]
        return ""

    chosen = {}
    for key in ALL_KEYS:
        have = existing(key)
        usable = have and have.lower() not in KNOWN_WEAK and len(have) >= MIN_LENGTH
        chosen[key] = have if (only_missing and usable) else new_secret(key)

    changes, new_texts = [], {}
    for rel, keys in FILE_KEYS.items():
        updates = {k: chosen[k] for k in keys}
        new_texts[rel] = set_values(texts[rel], updates)
        for key in keys:
            old = current[rel].get(key, "")
            if old != chosen[key]:
                changes.append((rel, key, fingerprint(old), fingerprint(chosen[key])))
    return new_texts, changes, chosen


def apply_plan(root: Path, new_texts: dict, backup: bool) -> list:
    """Write the files (backing the old ones up first). Returns the backup paths."""
    backups = []
    for rel, text in new_texts.items():
        path = root / rel
        if backup and path.exists():
            bak = path.with_name(path.name + ".bak")
            write_private(bak, path.read_text())
            backups.append(bak)
        write_private(path, text)
    return backups


# ---- applying to the running stack + verification -----------------------------------

def compose_cmd():
    return os.environ.get("COMPOSE", "docker compose").split()


def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=300)


def http(method, url, headers=None, data=None, timeout=15):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def restart_services(root: Path, runner=run):
    """Recreate the containers that read the secrets. Redis/ClamAV do not use them."""
    steps = [("api + object storage", compose_cmd() + ["up", "-d", "--force-recreate", "--no-deps", "api", "rustfs"], root)]
    present = runner(["docker", "ps", "-a", "--filter", "name=usb-scanner-frontend", "-q"], root)
    if present.stdout.strip():
        steps.append(("frontend", compose_cmd() + ["up", "-d", "--force-recreate"], root / "frontend"))
    for label, cmd, cwd in steps:
        result = runner(cmd, cwd)
        if result.returncode != 0:
            raise RuntimeError(f"could not restart {label}: {result.stderr.strip()[-300:]}")
        print(f"  restarted {label}")
    return [label for label, _, _ in steps]


def verify(api_url, new_key, old_key, frontend_url=None, request=http, sleep=time.sleep, tries=45):
    """Prove the running services use the NEW secrets. Returns (list of (ok, message))."""
    results = []
    for _ in range(tries):                                      # wait for the API
        try:
            status, body = request("GET", f"{api_url}/stats", {"X-API-Key": new_key})
            if status == 200:
                break
        except Exception:
            pass
        sleep(2)
    else:
        return [(False, "API did not become reachable with the new key")]
    results.append((True, "API accepts the new API key"))
    results.append((True, "ClamAV reachable") if json.loads(body).get("clamd_status") else (False, "ClamAV not reachable"))
    if old_key and old_key != new_key:
        status, _ = request("GET", f"{api_url}/stats", {"X-API-Key": old_key})
        results.append((status == 403, "API rejects the old API key" if status == 403
                        else f"API answered {status} to the OLD key (expected 403)"))
    if frontend_url:
        try:
            status, body = request("GET", f"{frontend_url}/api/scan-status/rotation-check")
            msg = json.loads(body).get("message", "") if status == 200 else ""
            ok = status == 200 and "Invalid API key" not in msg
            results.append((ok, "frontend authenticates to the API with the new key" if ok
                            else f"frontend cannot authenticate to the API ({msg or status})"))
        except Exception as e:
            results.append((None, f"frontend not checked ({type(e).__name__})"))
    return results


# ---- command line -------------------------------------------------------------------------

def main(argv=None, root: Path = ROOT, runner=run, request=http, sleep=time.sleep) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="validate the files and exit")
    ap.add_argument("--only-missing", action="store_true", help="create/fill blanks; keep every usable secret")
    ap.add_argument("--dry-run", action="store_true", help="show what would change; write nothing")
    ap.add_argument("--apply", action="store_true", help="after writing, recreate the services and verify")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    ap.add_argument("--no-backup", action="store_true", help="do not keep .env.bak copies of the old files")
    args = ap.parse_args(argv)

    if args.check:
        problems = check(root)
        for p in problems:
            print(f"PROBLEM  {p}")
        print("secrets OK: both files present, strong, consistent, mode 600" if not problems else f"\n{len(problems)} problem(s)")
        return 1 if problems else 0

    new_texts, changes, chosen = plan(root, args.only_missing)
    if not changes:
        print("Nothing to change: all secrets are already set and strong.")
        return 0
    for rel, key, old, new in changes:
        print(f"  {rel:<14} {key:<19} {old} -> {new}")
    if args.dry_run:
        print("\n(dry run: nothing written)")
        return 0

    if not args.only_missing and not args.yes:
        if not sys.stdin.isatty():
            print("Refusing to rotate non-interactively without --yes.", file=sys.stderr)
            return 2
        print("\nOld secrets stop working once the services are recreated; Flask sessions are invalidated.")
        if input("Rotate now? [y/N] ").strip().lower() != "y":
            print("Aborted.")
            return 2

    old_env = parse_env(read_text(root, ROOT_ENV)) if (root / ROOT_ENV).exists() else {}
    backups = apply_plan(root, new_texts, backup=not args.no_backup)
    print(f"\nWrote {ROOT_ENV} and {FRONTEND_ENV} (mode 600).")
    for b in backups:
        print(f"  backup of the old file: {b.relative_to(root)}  (holds the OLD secrets: delete it once all is well)")

    problems = check(root)
    if problems:
        print("\nThe new files fail validation:", *problems, sep="\n  ")
        return 1

    if not args.apply:
        print("\nNot applied to the running stack. To use the new secrets:  make up && make up-frontend")
        return 0

    print("\nRestarting services...")
    try:
        restart_services(root, runner)
    except RuntimeError as e:
        print(f"FAILED: {e}\nThe files are updated; run `make up` to apply them.", file=sys.stderr)
        return 1
    env = parse_env((root / ROOT_ENV).read_text())
    port = os.environ.get("AV_API_URL", "http://localhost:8000").rstrip("/")
    frontend = os.environ.get("AV_FRONTEND_URL", "http://localhost:5000").rstrip("/")
    ran_frontend = bool(runner(["docker", "ps", "-q", "--filter", "name=usb-scanner-frontend"], root).stdout.strip())
    print("Verifying...")
    results = verify(port, env["API_KEY"], old_env.get("API_KEY"), frontend if ran_frontend else None, request, sleep)
    for ok, message in results:
        print(f"  {'ok  ' if ok else ('skip' if ok is None else 'FAIL')}  {message}")
    return 0 if all(ok is not False for ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
