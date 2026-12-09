from radar.models import Severity
from radar.sources.github.vocab import GitHubEvent
from radar.signals.github import unreviewed_merge
from tests.helpers import NOW, event, identity

MERGE = GitHubEvent.PULL_REQUEST_MERGED


def test_fires_when_pr_merged_without_approval():
    [f] = unreviewed_merge.detect(identity(), [event(MERGE, number=42, approvals=0)], [], now=NOW)
    assert f.signal == "unreviewed_merge"
    assert f.severity is Severity.MEDIUM
    assert "#42" in f.reason


def test_silent_when_pr_had_one_approval():
    e = event(MERGE, number=42, approvals=1)
    assert unreviewed_merge.detect(identity(), [e], [], now=NOW) == []
