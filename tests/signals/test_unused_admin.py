from radar.models import EventKind, Severity
from radar.signals import unused_admin
from tests.helpers import NOW, event, identity


def test_fires_when_admin_held_14_days_without_activity():
    me = identity(admin_repos={"acme/api": 14})
    [f] = unused_admin.detect(me, [], [], now=NOW)
    assert f.signal == "unused_admin"
    assert f.severity is Severity.LOW
    assert f.date == NOW
    assert "acme/api" in f.reason


def test_silent_when_admin_used_recently():
    me = identity(admin_repos={"acme/api": 20})
    recent_push = event(EventKind.PUSH, age_days=3, repo="acme/api", files=["src/x.py"])
    assert unused_admin.detect(me, [recent_push], [], now=NOW) == []


def test_silent_when_admin_granted_13_days_ago():
    me = identity(admin_repos={"acme/api": 13})
    assert unused_admin.detect(me, [], [], now=NOW) == []


def test_activity_on_another_repo_does_not_count():
    me = identity(admin_repos={"acme/api": 20})
    other_push = event(EventKind.PUSH, age_days=3, repo="acme/web", files=["src/x.py"])
    assert len(unused_admin.detect(me, [other_push], [], now=NOW)) == 1


def test_old_activity_does_not_count():
    me = identity(admin_repos={"acme/api": 20})
    old_push = event(EventKind.PUSH, age_days=15, repo="acme/api", files=["src/x.py"])
    assert len(unused_admin.detect(me, [old_push], [], now=NOW)) == 1
