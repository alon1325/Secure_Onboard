from radar.models import Severity
from radar.sources.github.vocab import GitHubEvent
from radar.signals.access import unused_admin
from tests.helpers import NOW, days_ago, event, identity


def test_fires_when_admin_held_14_days_without_activity():
    me = identity(admin_repos={"acme/api": 14})
    [f] = unused_admin.detect(me, [], [], now=NOW)
    assert f.signal == "unused_admin"
    assert f.severity is Severity.LOW
    assert f.date == NOW
    assert f.since == days_ago(14)  # never used: idle since the grant
    assert "admin rights on api " in f.reason
    assert "since 18 May 2026" in f.reason


def test_silent_when_admin_used_recently():
    me = identity(admin_repos={"acme/api": 20})
    recent_push = event(GitHubEvent.PUSH, age_days=3, repo="acme/api", files=["src/x.py"])
    assert unused_admin.detect(me, [recent_push], [], now=NOW) == []


def test_silent_when_activity_exactly_14_days_ago():
    me = identity(admin_repos={"acme/api": 20})
    push = event(GitHubEvent.PUSH, age_days=14, repo="acme/api", files=["src/x.py"])
    assert unused_admin.detect(me, [push], [], now=NOW) == []


def test_silent_when_admin_granted_13_days_ago():
    me = identity(admin_repos={"acme/api": 13})
    assert unused_admin.detect(me, [], [], now=NOW) == []


def test_activity_on_another_repo_does_not_count():
    me = identity(admin_repos={"acme/api": 20})
    other_push = event(GitHubEvent.PUSH, age_days=3, repo="acme/web", files=["src/x.py"])
    assert len(unused_admin.detect(me, [other_push], [], now=NOW)) == 1


def test_old_activity_does_not_count_and_sets_since():
    me = identity(admin_repos={"acme/api": 20})
    old_push = event(GitHubEvent.PUSH, age_days=15, repo="acme/api", files=["src/x.py"])
    [f] = unused_admin.detect(me, [old_push], [], now=NOW)
    assert f.since == days_ago(15)
