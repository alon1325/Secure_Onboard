"""GitHubSource end to end against a fake GitHub, then through the engine."""

from datetime import timedelta

import pytest

from radar.credentials import Secret
from radar.engine import analyze
from radar.models import Identity, Level
from radar.sources import merge_into
from radar.sources.github import GitHubSource
from radar.sources.github.client import GitHubClient
from radar.sources.github.normalize import grant_key
from radar.sources.github.vocab import GitHubEvent
from tests.helpers import NOW, days_ago
from tests.sources.github.fake import FakeGitHub, Status

TOKEN = "test-token-value-456"
LEAKED = "AKIA" + "W" * 16
SINCE = NOW - timedelta(days=30)


def iso(days: float) -> str:
    return days_ago(days).strftime("%Y-%m-%dT%H:%M:%SZ")


def people() -> list[Identity]:
    return [
        Identity("dana", "Dana Levi", "payments", days_ago(20), {"github": "dana-l"}),
        Identity("omer", "Omer Katz", "platform", days_ago(18), {"github": "Omer-K"}),
        Identity("noa", "Noa Shalev", "payments", days_ago(10), {}),  # no GitHub account
    ]


def commits_for(query):
    if query.get("author") == "dana-l":
        return [{"sha": "c1"}]
    return []


def routes(**overrides):
    r = {
        "/orgs/acme/members": [{"login": "dana-l"}, {"login": "omer-k"}, {"login": "lead"}],
        "/orgs/acme/repos": [
            {"full_name": "acme/api"},
            {"full_name": "acme/web"},
            {"full_name": "acme/old", "archived": True},
        ],
        "/repos/acme/api/collaborators": [
            {"login": "dana-l", "permissions": {"push": True, "pull": True}},
            {"login": "omer-k", "permissions": {"admin": True}},
            {"login": "lead", "permissions": {"admin": True}},
        ],
        "/repos/acme/web/collaborators": [{"login": "omer-k", "permissions": {"admin": True}}],
        "/repos/acme/api/commits": commits_for,
        "/repos/acme/web/commits": [],
        "/repos/acme/api/commits/c1": {
            "sha": "c1", "author": {"login": "dana-l"}, "html_url": "https://github.com/acme/api/commit/c1",
            "commit": {"committer": {"date": iso(9)}},
            "files": [{"filename": ".github/workflows/deploy.yml"}],
        },
        "/repos/acme/api/pulls": [
            {"number": 7, "merged_at": iso(8), "updated_at": iso(8)},
            {"number": 6, "merged_at": None, "updated_at": iso(10)},
            {"number": 2, "merged_at": iso(40), "updated_at": iso(40)},  # older than window: stop
        ],
        "/repos/acme/api/pulls/7": {
            "number": 7, "merged_at": iso(8), "merged_by": {"login": "dana-l"},
            "html_url": "https://github.com/acme/api/pull/7",
        },
        "/repos/acme/api/pulls/7/reviews": [],
        "/repos/acme/web/pulls": [],
        "/repos/acme/api/events": [],
        "/repos/acme/web/events": [
            {"id": "e1", "type": "MemberEvent", "actor": {"login": "omer-k"}, "created_at": iso(5),
             "payload": {"action": "added", "member": {"login": "freelance-ops-42"}}},
            {"id": "e2", "type": "PublicEvent", "actor": {"login": "omer-k"}, "created_at": iso(45)},
        ],
        "/repos/acme/api/invitations": [],
        "/repos/acme/web/invitations": [],
        "/orgs/acme/secret-scanning/alerts": [
            {"number": 3, "created_at": iso(17), "secret_type_display_name": "AWS Access Key ID",
             "secret": LEAKED, "resolution": None, "repository": {"full_name": "acme/api"},
             "html_url": "https://github.com/acme/api/security/secret-scanning/3"},
        ],
        "/repos/acme/api/secret-scanning/alerts/3/locations": [
            {"type": "commit", "details": {"commit_sha": "s3"}},
        ],
        "/repos/acme/api/commits/s3": {"sha": "s3", "author": {"login": "dana-l"}},
    }
    r.update(overrides)
    return r


def collect(route_table, first_seen=None, now=NOW):
    fake = FakeGitHub(route_table)
    source = GitHubSource("acme", GitHubClient(Secret(TOKEN), transport=fake), first_seen if first_seen is not None else {})
    data = source.collect(people(), since=now - timedelta(days=30), now=now)
    return data, fake, source


def test_grants_only_for_roster_people_and_archived_repos_skipped():
    data, fake, _ = collect(routes())
    assert set(data.grants) == {"dana", "omer"}
    assert {(g.resource, g.role, g.privileged) for g in data.grants["omer"]} == {
        ("acme/api", "admin", True),
        ("acme/web", "admin", True),
    }
    assert not any("acme/old" in p for p in fake.paths())


def test_events_are_normalized_with_canonical_ids():
    data, _, _ = collect(routes())
    kinds = sorted((e.actor_id, e.kind) for e in data.events)
    assert kinds == [
        ("dana", GitHubEvent.PULL_REQUEST_MERGED),
        ("dana", GitHubEvent.PUSH),
        ("dana", GitHubEvent.SECRET_SCANNING_ALERT),
        ("omer", GitHubEvent.COLLABORATOR_ADDED),
    ]  # the PublicEvent from 45 days ago is outside the window
    assert data.warnings == ()


def test_pull_listing_stops_at_the_window():
    _, fake, _ = collect(routes())
    assert "/repos/acme/api/pulls/2" not in fake.paths()


def test_secret_value_never_leaves_the_source():
    data, _, _ = collect(routes())
    assert LEAKED not in repr(data)


def test_token_is_only_in_the_auth_header():
    data, fake, source = collect(routes())
    assert all(c.headers["Authorization"] == f"Bearer {TOKEN}" for c in fake.calls)
    assert all(TOKEN not in c.path and TOKEN not in str(c.query) for c in fake.calls)
    assert TOKEN not in repr(data) and TOKEN not in repr(source.client)


def test_unavailable_features_become_warnings_not_failures():
    table = routes()
    table["/orgs/acme/secret-scanning/alerts"] = Status(403, {"message": "Advanced Security must be enabled"})
    del table["/repos/acme/web/events"]
    data, _, _ = collect(table)
    assert any(w.startswith("secret scanning: not available") for w in data.warnings)
    assert any(w.startswith("acme/web events") for w in data.warnings)
    assert GitHubEvent.SECRET_SCANNING_ALERT not in {e.kind for e in data.events}


def test_first_seen_is_recorded_and_kept_across_runs():
    first_seen = {}
    collect(routes(), first_seen)
    key = grant_key("acme/web", "omer-k", "admin")
    assert first_seen[key] == NOW
    later = NOW + timedelta(days=5)
    data, _, _ = collect(routes(), first_seen, now=later)
    web = next(g for g in data.grants["omer"] if g.resource == "acme/web")
    assert web.granted_at == NOW  # still the first sighting, not "later"


def test_end_to_end_through_the_engine():
    data, _, _ = collect(routes())
    identities, events = merge_into(people(), [data])
    cards = {c.identity_id: c for c in analyze(identities, events, now=NOW)}
    dana = cards["dana"]
    assert {f.signal for f in dana.findings} == {"secret_pushed", "ci_config_changed", "unreviewed_merge"}
    assert dana.level is Level.URGENT
    omer = cards["omer"]
    assert "external_access_granted" in {f.signal for f in omer.findings}
    assert omer.level is Level.REVIEW
    assert cards["noa"].level is Level.OK


def test_roster_without_github_accounts_returns_a_warning():
    fake = FakeGitHub({})
    source = GitHubSource("acme", GitHubClient(Secret(TOKEN), transport=fake), {})
    data = source.collect([people()[2]], since=SINCE, now=NOW)
    assert data.warnings and not fake.calls


def test_rejects_unsafe_org_name():
    with pytest.raises(ValueError):
        GitHubSource("acme/../x", GitHubClient(Secret(TOKEN), transport=FakeGitHub({})), {})
