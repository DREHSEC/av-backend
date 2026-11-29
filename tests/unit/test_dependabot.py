"""Dependabot covers every manifest in the repo, safely. (Text-based: no YAML dependency;
the file was also validated against the official JSON schema when it was written.)"""
import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = ROOT / ".github" / "dependabot.yml"
CONFIG = CONFIG_PATH.read_text()
SKIP_DIRS = {".git", "venv", ".venv", "node_modules", "__pycache__"}


def blocks():
    """[(ecosystem, directory, block_text)] for each `- package-ecosystem:` entry."""
    parts = re.split(r"^  - (?=package-ecosystem:)", CONFIG, flags=re.M)[1:]
    out = []
    for part in parts:
        eco = re.search(r'package-ecosystem:\s*"([\w-]+)"', part).group(1)
        directory = re.search(r'directory:\s*"([^"]+)"', part).group(1)
        out.append((eco, directory, part))
    return out


def configured():
    return {(eco, directory) for eco, directory, _ in blocks()}


def repo_files(name_pattern):
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            if re.fullmatch(name_pattern, f):
                yield Path(dirpath) / f


def as_dependabot_dir(path: Path) -> str:
    rel = path.parent.relative_to(ROOT).as_posix()
    return "/" if rel == "." else f"/{rel}"


# --------------------------------------------------------------- coverage ----

def test_config_is_version_2():
    assert re.search(r"^version:\s*2\s*$", CONFIG, re.M)


def test_every_dockerfile_is_covered():
    needed = {("docker", as_dependabot_dir(p)) for p in repo_files(r"Dockerfile(\..+)?")}
    assert needed, "expected Dockerfiles in the repo"
    assert needed <= configured(), f"Dockerfile(s) without Dependabot coverage: {needed - configured()}"


def test_every_pinned_requirements_file_is_covered():
    pinned = {p for p in repo_files(r"requirements.*\.txt") if re.search(r"^[\w.-]+==", p.read_text(), re.M)}
    needed = {("pip", as_dependabot_dir(p)) for p in pinned}
    assert {d for _, d in needed} >= {"/api", "/frontend"}
    assert needed <= configured(), f"pinned requirements without coverage: {needed - configured()}"


def test_every_compose_file_with_images_is_covered():
    with_images = [p for p in repo_files(r"(docker-)?compose.*\.ya?ml") if re.search(r"^\s*image:", p.read_text(), re.M)]
    assert with_images, "expected docker-compose.yml with images"
    needed = {("docker-compose", as_dependabot_dir(p)) for p in with_images}
    assert needed <= configured(), f"compose file(s) with images but no coverage: {needed - configured()}"


def test_github_actions_are_covered():
    assert list((ROOT / ".github" / "workflows").glob("*.y*ml"))
    assert ("github-actions", "/") in configured()


def test_no_stale_entries_each_directory_has_its_manifest():
    manifest = {
        "docker": lambda d: any(d.glob("Dockerfile*")),
        "pip": lambda d: any(d.glob("requirements*.txt")),
        "docker-compose": lambda d: any(d.glob("*compose*.y*ml")),
        "github-actions": lambda d: (d / ".github" / "workflows").is_dir(),
    }
    for eco, directory, _ in blocks():
        assert eco in manifest, f"unexpected ecosystem {eco}"
        folder = ROOT / directory.lstrip("/")
        assert folder.is_dir() and manifest[eco](folder), f"{eco} entry for {directory} has no manifest there"


def test_no_duplicate_ecosystem_directory_pairs():
    pairs = [(e, d) for e, d, _ in blocks()]
    assert len(pairs) == len(set(pairs))


# ---------------------------------------------------------------- policy -----

@pytest.mark.parametrize("eco,directory,block", blocks(), ids=lambda v: v if isinstance(v, str) and len(v) < 20 else "")
def test_every_entry_has_a_schedule_a_cooldown_and_a_pr_limit(eco, directory, block):
    assert re.search(r'interval:\s*"(daily|weekly|monthly)"', block), f"{eco} {directory}: no schedule"
    days = re.search(r"cooldown:\s*\n\s+default-days:\s*(\d+)", block)
    assert days and int(days.group(1)) >= 3, f"{eco} {directory}: wait a few days before taking brand-new releases"
    assert re.search(r"open-pull-requests-limit:\s*\d+", block), f"{eco} {directory}: bound the PR count"


def test_python_base_images_stay_on_their_minor_line():
    for eco, directory, block in blocks():
        if eco == "docker":
            assert 'dependency-name: "python"' in block and "semver-major" in block and "semver-minor" in block, \
                f"{directory}: a Python minor/major bump must be a deliberate change, not an automatic PR"


def test_python_requirements_move_together_in_a_minor_and_patch_group():
    for eco, directory, block in blocks():
        if eco == "pip":
            assert re.search(r'groups:\s*\n\s+[\w-]+:\s*\n\s+update-types:\s*\["minor",\s*"patch"\]', block), \
                f"{directory}: group minor+patch (interlocked packages)"


def test_nothing_that_runs_untrusted_code_or_widens_access():
    assert "insecure-external-code-execution" not in CONFIG      # would let update jobs run package build scripts
    assert "registries:" not in CONFIG and "target-branch" not in CONFIG


def test_docs_explain_that_ci_does_not_test_container_updates():
    assert "make up && make test-all" in CONFIG
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "make up" in compose and "Dependabot" in compose
