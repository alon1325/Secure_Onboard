from radar.models import Severity
from radar.sources.github.vocab import GitHubEvent
from radar.signals.github import repo_made_public
from tests.helpers import NOW, event, identity

VIS = GitHubEvent.REPO_VISIBILITY_CHANGED


def test_fires_when_private_repo_made_public():
    [f] = repo_made_public.detect(identity(), [event(VIS, **{"from": "private", "to": "public"})], [], now=NOW)
    assert f.signal == "repo_made_public"
    assert f.severity is Severity.HIGH
    assert "public" in f.reason


def test_silent_when_public_repo_made_private():
    e = event(VIS, **{"from": "public", "to": "private"})
    assert repo_made_public.detect(identity(), [e], [], now=NOW) == []


def test_silent_when_private_repo_made_internal():
    e = event(VIS, **{"from": "private", "to": "internal"})
    assert repo_made_public.detect(identity(), [e], [], now=NOW) == []
