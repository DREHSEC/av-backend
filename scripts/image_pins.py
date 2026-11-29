#!/usr/bin/env python3
"""Checks that every container image reference is pinned to a version AND a digest,
and (with network access) whether a pinned tag has since been rebuilt upstream.

    python3 scripts/image_pins.py            # offline: every image must be pinned
    python3 scripts/image_pins.py --online   # also compare each pin to Docker Hub now

Pins look like:   image: redis:8.12.0-alpine@sha256:<64 hex>   /   FROM python:3.11.18-slim@sha256:<64 hex>
The digest is the multi-arch *index* digest, so the same pin works on amd64 and arm64.
Exit status: 0 all good, 1 unpinned/missing/drifted.
"""
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = ["docker-compose.yml", "frontend/docker-compose.yml", "api/Dockerfile", "frontend/Dockerfile"]

IMAGE_LINE = re.compile(r"^\s*(?:image:\s*|FROM\s+(?:--platform=\S+\s+)?)(?P<ref>[^\s#]+)", re.IGNORECASE)
REF = re.compile(r"^(?P<name>[^:@\s]+)(?::(?P<tag>[^@\s]+))?(?:@(?P<digest>sha256:[0-9a-f]{64}))?$")


def find_references(text: str, filename: str = ""):
    """Yield dicts (file, line, name, tag, digest) for each image reference in `text`."""
    for number, line in enumerate(text.splitlines(), start=1):
        m = IMAGE_LINE.match(line)
        if not m or "${" in m["ref"]:          # skip build args / variables
            continue
        ref = REF.match(m["ref"].strip("\"'"))      # YAML may quote the value
        if ref:
            yield {"file": filename, "line": number, "name": ref["name"],
                   "tag": ref["tag"], "digest": ref["digest"]}


def all_references(root: Path = ROOT):
    refs = []
    for rel in FILES:
        path = root / rel
        if path.exists():
            refs += list(find_references(path.read_text(), rel))
    return refs


def problem(ref) -> str:
    """Why this reference is not properly pinned ('' if it is)."""
    if not ref["tag"] or ref["tag"] == "latest":
        return "no version tag (or :latest)"
    if not ref["digest"]:
        return "no @sha256 digest"
    return ""


def _hub_repo(name: str) -> str:
    name = name.removeprefix("docker.io/")
    return name if "/" in name else f"library/{name}"


def registry_digest(name: str, tag: str):
    """Current index digest of name:tag on Docker Hub, or None if the tag does not exist."""
    repo = _hub_repo(name)
    token_url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
    token = json.load(urllib.request.urlopen(token_url, timeout=30))["token"]
    accept = ",".join(["application/vnd.oci.image.index.v1+json",
                       "application/vnd.docker.distribution.manifest.list.v2+json",
                       "application/vnd.oci.image.manifest.v1+json",
                       "application/vnd.docker.distribution.manifest.v2+json"])
    req = urllib.request.Request(f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}",
                                 headers={"Authorization": f"Bearer {token}", "Accept": accept})
    try:
        return urllib.request.urlopen(req, timeout=30).headers["Docker-Content-Digest"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def main(argv) -> int:
    online = "--online" in argv
    refs = all_references()
    failed = False
    for ref in refs:
        where = f"{ref['file']}:{ref['line']}"
        label = f"{ref['name']}:{ref['tag'] or '-'}"
        why = problem(ref)
        if why:
            print(f"UNPINNED  {label:<42} {where}  ({why})")
            failed = True
            continue
        if not online:
            print(f"pinned    {label:<42} {where}")
            continue
        try:
            current = registry_digest(ref["name"], ref["tag"])
        except Exception as e:                      # network trouble: report, don't guess
            print(f"UNKNOWN   {label:<42} {where}  (registry query failed: {e})")
            failed = True
            continue
        if current is None:
            print(f"MISSING   {label:<42} {where}  (tag no longer exists upstream)")
            failed = True
        elif current != ref["digest"]:
            print(f"DRIFT     {label:<42} {where}\n"
                  f"            pinned  {ref['digest']}\n            now     {current}\n"
                  f"            (tag was rebuilt upstream, e.g. security patches: update the pin, then rebuild and test)")
            failed = True
        else:
            print(f"current   {label:<42} {where}")
    print(f"\n{len(refs)} image reference(s) checked" + (" against Docker Hub" if online else " (offline)"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
