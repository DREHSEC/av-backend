"""GitHub Actions workflows stay pinned, least-privilege and wired to the Makefile.
(Text-based on purpose: no YAML dependency. actionlint covers full syntax.)"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
TEXT = {p.name: p.read_text() for p in WORKFLOWS}
MAKEFILE = (ROOT / "Makefile").read_text()


def code_lines(text):
    """Lines with comments stripped (so a '# ... pull_request_target' note doesn't count)."""
    return [re.sub(r"\s+#.*$", "", line) for line in text.splitlines() if not line.lstrip().startswith("#")]


def test_the_expected_workflows_exist():
    assert {"ci.yml", "supply-chain.yml"} <= set(TEXT)


@pytest.mark.parametrize("name", TEXT)
def test_every_action_is_pinned_to_a_full_commit_sha_with_a_version_comment(name):
    uses = [l for l in TEXT[name].splitlines() if re.match(r"\s*(-\s*)?uses:", l)]
    assert uses, "workflow uses no actions (expected checkout/setup-python)"
    for line in uses:
        assert re.search(r"uses:\s*[\w.-]+/[\w./-]+@[0-9a-f]{40}\s+#\s*v?\d", line), \
            f"{name}: pin to a 40-hex commit SHA and note the version: {line.strip()}"


@pytest.mark.parametrize("name", TEXT)
def test_default_token_is_read_only(name):
    body = "\n".join(code_lines(TEXT[name]))
    assert re.search(r"^permissions:\s*\n\s+contents:\s*read\s*$", body, re.M), f"{name}: need top-level `permissions: contents: read`"
    assert not re.search(r":\s*write\b", body), f"{name}: no job should need write permissions"


@pytest.mark.parametrize("name", TEXT)
def test_dangerous_triggers_and_secrets_are_not_used(name):
    body = "\n".join(code_lines(TEXT[name]))
    assert "pull_request_target" not in body        # would run fork code with a privileged token
    assert "workflow_run" not in body
    assert "secrets." not in body                   # nothing here needs a secret; keep it that way
    for line in body.splitlines():                  # script injection: never put ${{ }} into a shell command
        if re.match(r"\s*(-\s*)?run:", line):
            assert "${{" not in line, f"{name}: expression inside a run: command: {line.strip()}"


@pytest.mark.parametrize("name", TEXT)
def test_runners_are_pinned_and_jobs_have_timeouts(name):
    body = "\n".join(code_lines(TEXT[name]))
    runners = re.findall(r"runs-on:\s*(\S+)", body)
    assert runners and not [r for r in runners if r.endswith("latest")], f"{name}: pin the runner image: {runners}"
    assert len(re.findall(r"timeout-minutes:\s*\d+", body)) == len(runners), f"{name}: every job needs timeout-minutes"


@pytest.mark.parametrize("name", TEXT)
def test_checkout_does_not_keep_credentials(name):
    checkouts = re.findall(r"actions/checkout@.*?(?=\n\s*-\s|\Z)", TEXT[name], re.S)
    assert checkouts and all("persist-credentials: false" in c for c in checkouts)


def test_ci_runs_make_check_on_push_and_pull_request_on_both_python_versions():
    ci = "\n".join(code_lines(TEXT["ci.yml"]))
    assert re.search(r"^on:\s*\n\s+push:", ci, re.M) and "pull_request:" in ci
    assert re.search(r"run:\s*make check\s*$", ci, re.M)
    assert '"3.11"' in ci and '"3.12"' in ci          # the API and frontend image versions
    assert "cancel-in-progress: true" in ci


def test_scheduled_workflow_runs_both_supply_chain_checks_daily():
    sc = "\n".join(code_lines(TEXT["supply-chain.yml"]))
    cron = re.search(r'cron:\s*"([^"]+)"', sc)
    assert cron, "no schedule"
    minute, hour, dom, month, dow = cron.group(1).split()
    assert (dom, month, dow) == ("*", "*", "*") and minute.isdigit() and hour.isdigit()
    assert minute not in ("0", "00"), "avoid the top of the hour, when GitHub's schedule queue is busiest"
    assert re.search(r"run:\s*make audit\s*$", sc, re.M)
    assert re.search(r"run:\s*make images-check\s*$", sc, re.M)
    assert "workflow_dispatch" in sc                   # can be run by hand


def test_the_make_targets_the_workflows_call_exist():
    for target in ("check", "audit", "images-check"):
        assert re.search(rf"^{target}:", MAKEFILE, re.M), f"Makefile has no `{target}` target"


def test_make_check_needs_no_secrets_or_running_stack():
    """CI has no .env and no Docker stack: `check` must not depend on either."""
    check = re.search(r"^check:.*$", MAKEFILE, re.M).group(0)
    assert "env-check" not in check and "integration" not in check and "up" not in check.split(":")[1].split()
    audit_rule = re.search(r"^audit:.*$", MAKEFILE, re.M).group(0)
    assert "env-check" not in audit_rule
