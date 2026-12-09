from radar.models import Identity, Severity
from radar.signals.access import access_above_peers
from tests.helpers import NOW, days_ago, identity


def admin_on(n: int, id: str) -> Identity:
    return identity(id, admin_repos={f"acme/r{i}": 10 for i in range(n)})


def test_fires_at_six_repos_when_peers_have_one():
    peers = [admin_on(1, "p1"), admin_on(1, "p2"), admin_on(1, "p3")]
    [f] = access_above_peers.detect(admin_on(6, "u1"), [], peers, now=NOW)
    assert f.signal == "access_above_peers"
    assert f.severity is Severity.MEDIUM
    assert f.date == NOW
    assert f.since is not None
    assert "6 repositories" in f.reason


def test_since_is_the_grant_that_crossed_the_line():
    peers = [admin_on(2, "p1")]
    me = identity("u1", admin_repos={"acme/a": 20, "acme/b": 12, "acme/c": 9, "acme/d": 5, "acme/e": 1})
    [f] = access_above_peers.detect(me, [], peers, now=NOW)
    assert f.since == days_ago(5)  # fourth grant reached 2 x 2


def test_since_respects_the_minimum():
    peers = [admin_on(1, "p1")]
    me = identity("u1", admin_repos={"acme/a": 20, "acme/b": 12, "acme/c": 5})
    [f] = access_above_peers.detect(me, [], peers, now=NOW)
    assert f.since == days_ago(5)  # 2 x 1 = 2, but the minimum is 3


def test_fires_at_exactly_twice_the_median():
    peers = [admin_on(2, "p1"), admin_on(2, "p2")]
    assert len(access_above_peers.detect(admin_on(4, "u1"), [], peers, now=NOW)) == 1


def test_silent_just_under_twice_the_median():
    peers = [admin_on(2, "p1"), admin_on(2, "p2")]
    assert access_above_peers.detect(admin_on(3, "u1"), [], peers, now=NOW) == []


def test_single_admin_in_team_without_admins_is_not_flagged():
    peers = [admin_on(0, "p1"), admin_on(0, "p2")]
    assert access_above_peers.detect(admin_on(1, "u1"), [], peers, now=NOW) == []


def test_two_admin_repos_is_below_the_minimum():
    # 2 >= 2 x floor(1), but 2 admin repos alone is ordinary
    peers = [admin_on(0, "p1"), admin_on(0, "p2")]
    assert access_above_peers.detect(admin_on(2, "u1"), [], peers, now=NOW) == []


def test_three_admin_repos_vs_none_is_flagged():
    peers = [admin_on(0, "p1"), admin_on(0, "p2")]
    assert len(access_above_peers.detect(admin_on(3, "u1"), [], peers, now=NOW)) == 1
