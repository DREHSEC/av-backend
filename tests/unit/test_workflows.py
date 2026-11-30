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


def ci_triggers():
    """(branches pushes are limited to or None if unfiltered/absent, has pull_request, has workflow_dispatch)."""
    ci = "\n".join(code_lines(TEXT["ci.yml"]))
    on = re.search(r"^on:\s*\n((?:[ \t]+.*\n|\n)+)", ci + "\n", re.M)
    assert on, "ci.yml has no `on:` block"
    block = on.group(1)
    push = re.search(r"^  push:\s*\n(?:[ ]{4,}\S.*\n)*", block, re.M)      # the lines indented below `push:`
    branches = None
    if push:
        inline = re.search(r"branches:\s*\[([^\]]*)\]", push.group(0))
        listed = re.search(r"branches:[ \t]*\n((?:[ \t]+-[ \t]*\S+[ \t]*\n?)+)", push.group(0))
        if inline:
            branches = [b.strip().strip("\"'") for b in inline.group(1).split(",") if b.strip()]
        elif listed:
            branches = [l.strip()[1:].strip().strip("\"'") for l in listed.group(1).splitlines() if l.strip()]
    return branches, bool(re.search(r"^  pull_request:", block, re.M)), bool(re.search(r"^  workflow_dispatch:", block, re.M))


def test_ci_runs_make_check_on_both_python_versions():
    ci = "\n".join(code_lines(TEXT["ci.yml"]))
    assert re.search(r"run:\s*make check\s*$", ci, re.M)
    assert '"3.11"' in ci and '"3.12"' in ci          # the API and frontend image versions
    assert "cancel-in-progress: true" in ci


def test_push_trigger_is_restricted_to_main_and_pull_requests_are_built():
    """An unfiltered `push:` plus `pull_request:` runs every check twice per pull request."""
    branches, has_pr, has_dispatch = ci_triggers()
    assert branches == ["main"], f"push must be limited to `branches: [main]`, got {branches}"
    assert has_pr, "pull requests must be built (the required checks come from the pull_request run)"
    assert has_dispatch


@pytest.mark.parametrize("scenario,event,branch,expected_runs", [
    ("commits pushed to a feature branch (no PR yet)", "push", "docs/x", 0),
    ("pull request opened or updated",                 "pull_request", "docs/x", 1),
    ("a push to a branch that HAS an open PR: the PR run covers it, the push adds none", "push", "docs/x", 0),
    ("merge: the commit lands on main",                "push", "main", 1),
    ("Dependabot branch push",                         "push", "dependabot/pip/api/x", 0),
])
def test_each_change_is_built_once(scenario, event, branch, expected_runs):
    branches, has_pr, _ = ci_triggers()
    fires = (event == "push" and branches is not None and branch in branches) or (event == "pull_request" and has_pr)
    assert int(fires) == expected_runs, scenario


def test_one_pull_request_update_starts_exactly_one_ci_run():
    """The thing this change is for: pushing to a PR branch fires a push event AND a pull_request event."""
    branches, has_pr, _ = ci_triggers()
    runs = int(branches is not None and "docs/x" in branches) + int(has_pr)
    assert runs == 1, f"{runs} CI runs per pull request update (expected exactly 1)"


@pytest.mark.parametrize("doc", ["README.md", "CLAUDE.md"])
def test_docs_describe_the_ci_triggers_accurately(doc):
    text = (ROOT / doc).read_text()
    stale = re.findall(r"every push and pull request|every push/PR|on every push(?! to)", text)
    assert not stale, f"{doc} still claims CI runs on every push: {stale}"
    assert "pull request" in text and "`main`" in text
    assert "no CI" in text or "not built on their own" in text, \
        f"{doc} should warn that a branch without a pull request gets no CI"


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


# ---- the documented workflow must match CI (the ruleset itself lives in GitHub settings) ----

def required_check_names():
    """Check names as GitHub reports them: the job `name:` template filled in per matrix entry."""
    ci = "\n".join(code_lines(TEXT["ci.yml"]))
    found = re.search(r"^\s+name:\s*(make check \(Python \$\{\{ matrix\.python \}\}\))\s*$", ci, re.M)
    assert found, ("ci.yml's job name no longer matches 'make check (Python ${{ matrix.python }})'. The required "
                   "status-check names in the GitHub ruleset and in the README/CLAUDE.md must change with it.")
    matrix = re.search(r"python:\s*\[([^\]]*)\]", ci)
    assert matrix, "could not find the Python matrix in ci.yml"
    template, versions = found.group(1), re.findall(r'"(\d+\.\d+)"', matrix.group(1))
    assert versions, "could not read the Python matrix from ci.yml"
    return [template.replace("${{ matrix.python }}", v) for v in versions]


def test_required_check_names_are_derived_correctly():
    assert required_check_names() == ["make check (Python 3.11)", "make check (Python 3.12)"]


@pytest.mark.parametrize("doc", ["README.md", "CLAUDE.md"])
def test_docs_list_every_required_check_name_from_ci_yml(doc):
    """If the job name or the Python matrix changes, the ruleset AND these docs must change with it."""
    text = (ROOT / doc).read_text()
    for name in required_check_names():
        assert name in text, f"{doc} does not mention the required check `{name}` (see 'Development workflow')"


def test_readme_documents_the_pull_request_workflow():
    text = (ROOT / "README.md").read_text()
    assert "## Development workflow" in text
    for needed in ("git push -u origin HEAD", "gh pr create", "gh pr checks", "gh pr merge", "make check", "GH013"):
        assert needed in text, f"README workflow section lacks `{needed}`"


def test_claude_md_tells_agents_never_to_push_to_main():
    text = (ROOT / "CLAUDE.md").read_text()
    assert "### Workflow: `main` is protected" in text
    assert "Never push to `main`" in text and "bypass" in text


@pytest.mark.parametrize("doc", ["README.md", "CLAUDE.md", "frontend/README.md"])
def test_public_docs_contain_no_internal_identifiers(doc):
    """The repository is public: no enterprise hostnames, local paths or personal e-mail addresses in the docs.
    (Deliberately generic: this test must not itself name any organisation or person.)"""
    text = (ROOT / doc).read_text()
    patterns = {
        "enterprise GitHub hostname": r"[\w-]+\.ghe\.com",
        "local home path": r"/Users/\w|/home/\w|[A-Za-z]:\\Users\\",
        "synced-folder path": r"OneDrive|Dropbox|iCloud",
        "e-mail address": r"[\w.+-]+@(?!example\.(com|org)\b)[\w-]+\.[\w.-]+",
    }
    hits = {label: sorted(set(re.findall(rx, text))) for label, rx in patterns.items() if re.search(rx, text)}
    assert not hits, f"{doc} mentions internal/personal identifiers: {hits}"
