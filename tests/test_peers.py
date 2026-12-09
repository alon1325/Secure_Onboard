from radar.peers import peer_baseline, privileged_count, team_medians, team_peers
from tests.helpers import admin_grant, identity


def test_team_peers_excludes_self_and_other_teams():
    me = identity("u1", team="payments")
    mate = identity("u2", team="payments")
    other = identity("u3", team="growth")
    assert team_peers(me, [me, mate, other]) == [mate]


def test_privileged_count_counts_distinct_resources_per_source():
    me = identity(
        admin_repos={"acme/a": 5, "acme/b": 5},
        grants=(admin_grant("prod", 5, source="aws"),),
    )
    assert privileged_count(me, "github") == 2
    assert privileged_count(me, "aws") == 1


def test_peer_baseline_is_median_of_peers():
    peers = [
        identity("p1", admin_repos={"r1": 5}),
        identity("p2", admin_repos={"r1": 5, "r2": 5, "r3": 5}),
        identity("p3", admin_repos={"r1": 5, "r2": 5}),
    ]
    assert peer_baseline(peers, "github") == 2


def test_peer_baseline_has_a_floor():
    assert peer_baseline([identity("p1"), identity("p2")], "github") == 1
    assert peer_baseline([], "github") == 1


def test_peer_baseline_ignores_other_sources():
    peers = [identity("p1", grants=tuple(admin_grant(f"acct{i}", 5, "aws") for i in range(5)))]
    assert peer_baseline(peers, "github") == 1  # floor; their AWS admin doesn't count


def test_team_medians_per_team():
    people = [
        identity("a", team="x", admin_repos={"r1": 5}),
        identity("b", team="x", admin_repos={"r1": 5, "r2": 5, "r3": 5}),
        identity("c", team="y"),
    ]
    assert team_medians(people, "github") == {"x": 2.0, "y": 0.0}
