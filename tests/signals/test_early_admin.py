from radar.models import Severity
from radar.signals import early_admin
from tests.helpers import NOW, days_ago, identity


def test_fires_when_admin_granted_on_day_6():
    # joined 20 days ago, admin granted 14 days ago -> day 6 of employment
    me = identity(joined_days_ago=20, admin_repos={"acme/api": 14})
    [f] = early_admin.detect(me, [], [], now=NOW)
    assert f.signal == "early_admin"
    assert f.severity is Severity.MEDIUM
    assert f.date == days_ago(14)
    assert "acme/api" in f.reason


def test_silent_when_admin_granted_on_day_7():
    me = identity(joined_days_ago=20, admin_repos={"acme/api": 13})
    assert early_admin.detect(me, [], [], now=NOW) == []


def test_one_finding_for_many_early_grants():
    me = identity(joined_days_ago=20, admin_repos={f"acme/r{i}": 18 for i in range(6)})
    [f] = early_admin.detect(me, [], [], now=NOW)
    assert all(f"acme/r{i}" in f.reason for i in range(6))
