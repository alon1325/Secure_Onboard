from radar.peers import admin_repo_count, peer_baseline, team_medians, team_peers
from tests.helpers import identity


def test_team_peers_excludes_self_and_other_teams():
    me = identity("u1", team="payments")
    mate = identity("u2", team="payments")
    other = identity("u3", team="growth")
    assert team_peers(me, [me, mate, other]) == [mate]


def test_admin_repo_count_counts_distinct_repos():
    me = identity(admin_repos={"acme/a": 5, "acme/b": 5})
    assert admin_repo_count(me) == 2


def test_peer_baseline_is_median_of_peers():
    peers = [
        identity("p1", admin_repos={"r1": 5}),
        identity("p2", admin_repos={"r1": 5, "r2": 5, "r3": 5}),
        identity("p3", admin_repos={"r1": 5, "r2": 5}),
    ]
    assert peer_baseline(peers) == 2


def test_peer_baseline_has_a_floor():
    assert peer_baseline([identity("p1"), identity("p2")]) == 1
    assert peer_baseline([]) == 1


def test_team_medians_per_team():
    people = [
        identity("a", team="x", admin_repos={"r1": 5}),
        identity("b", team="x", admin_repos={"r1": 5, "r2": 5, "r3": 5}),
        identity("c", team="y"),
    ]
    assert team_medians(people) == {"x": 2.0, "y": 0.0}
