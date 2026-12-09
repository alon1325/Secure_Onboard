"""Guard rails for the GitHub Actions workflows (plain-text checks, no YAML library)."""

import re
from pathlib import Path

import pytest

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
FILES = sorted(WORKFLOWS.glob("*.yml"))


def test_ci_and_pages_workflows_exist():
    assert {p.name for p in FILES} >= {"ci.yml", "pages.yml"}


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_workflow_is_offline_read_only_and_pinned(path):
    text = path.read_text(encoding="utf-8")
    # Default token is read-only; write scopes only appear per job.
    assert re.search(r"^permissions:\n  contents: read$", text, re.M)
    assert "write-all" not in text
    # CI never needs a credential or a live source.
    assert "secrets." not in text
    assert not re.search(r"\bradar (scan|serve)\b", text)
    # Third-party code is pinned to a full commit SHA.
    for ref in re.findall(r"uses: \S+@(\S+)", text):
        assert re.fullmatch(r"[0-9a-f]{40}", ref), f"unpinned action ref {ref}"
    # The checkout token is not left in .git/config for later steps.
    assert text.count("actions/checkout@") == text.count("persist-credentials: false")


def test_pages_publishes_only_synthetic_demo_from_main():
    text = (WORKFLOWS / "pages.yml").read_text(encoding="utf-8")
    assert "python -m radar demo --export site" in text
    assert "if: github.ref == 'refs/heads/main'" in text
    # Tests gate the publish.
    assert text.index("run: python -m pytest") < text.index("run: python -m radar demo --export")
