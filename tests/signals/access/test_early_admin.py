from radar.models import Severity
from radar.signals.access import early_admin
from tests.helpers import NOW, days_ago, identity


def test_fires_when_admin_granted_on_day_6():
    # joined 20 days ago, admin granted 14 days ago -> day 6 of employment
    me = identity(joined_days_ago=20, admin_repos={"acme/api": 14})
    [f] = early_admin.detect(me, [], [], now=NOW)
    assert f.signal == "early_admin"
    assert f.severity is Severity.MEDIUM
    assert f.date == days_ago(14)
    assert f.since == days_ago(14)
    assert "admin rights on api " in f.reason


def test_silent_when_admin_granted_on_day_7():
    me = identity(joined_days_ago=20, admin_repos={"acme/api": 13})
    assert early_admin.detect(me, [], [], now=NOW) == []


def test_one_finding_for_many_early_grants():
    # grants on days 2, 2.5, ... 4.5 of employment
    me = identity(joined_days_ago=20, admin_repos={f"acme/r{i}": 18 - i / 2 for i in range(6)})
    [f] = early_admin.detect(me, [], [], now=NOW)
    assert "6 repositories: r0, r1, r2 and 3 more" in f.reason
    assert f.since == days_ago(18)  # first early grant
    assert f.date == days_ago(15.5)  # latest early grant
