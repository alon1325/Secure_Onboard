import pytest

from radar.models import Severity
from radar.sources.github.vocab import GitHubEvent
from radar.signals.github import ci_config_changed
from radar.signals.github.ci_config_changed import is_ci_path
from tests.helpers import NOW, event, identity


def test_fires_when_workflow_file_pushed():
    e = event(GitHubEvent.PUSH, files=["src/app.py", ".github/workflows/deploy.yml"])
    [f] = ci_config_changed.detect(identity(), [e], [], now=NOW)
    assert f.signal == "ci_config_changed"
    assert f.severity is Severity.MEDIUM
    assert ".github/workflows/deploy.yml" in f.reason


def test_silent_when_push_touches_only_code():
    e = event(GitHubEvent.PUSH, files=["src/app.py", "docs/github/workflows.md"])
    assert ci_config_changed.detect(identity(), [e], [], now=NOW) == []


@pytest.mark.parametrize(
    "path, expected",
    [
        (".github/workflows/ci.yml", True),
        ("./.github/workflows/ci.yml", True),
        ("Jenkinsfile", True),
        ("services/api/Jenkinsfile", True),
        (".gitlab-ci.yml", True),
        ("github/workflows/ci.yml", False),
        ("Jenkinsfile.md", False),
    ],
)
def test_ci_path_matching(path, expected):
    assert is_ci_path(path) is expected
