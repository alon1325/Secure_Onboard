from radar.sources.github import normalize as n
from radar.sources.github.vocab import GitHubEvent
from tests.helpers import NOW, days_ago

INDEX = {"dana-l": "dana", "omer-k": "omer"}
MEMBERS = frozenset({"dana-l", "omer-k", "colleague"})
REPO = "acme/api"


def iso(days: float) -> str:
    return days_ago(days).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_role_of_picks_the_strongest_permission():
    assert n.role_of({"permissions": {"admin": True, "push": True, "pull": True}}) == "admin"
    assert n.role_of({"permissions": {"push": True, "pull": True}}) == "write"
    assert n.role_of({"permissions": {"pull": True}}) == "read"
    assert n.role_of({"role_name": "custom-role"}) == "custom-role"


def test_collaborator_grants_track_only_roster_people():
    collaborators = [
        {"login": "Dana-L", "permissions": {"admin": True}},
        {"login": "omer-k", "permissions": {"push": True}},
        {"login": "someone-else", "permissions": {"admin": True}},
    ]
    seen_before = {n.grant_key(REPO, "dana-l", "admin"): days_ago(12)}
    grants = n.collaborator_grants(REPO, collaborators, INDEX, seen_before, NOW)
    assert set(grants) == {"dana", "omer"}
    [dana] = grants["dana"]
    assert dana.privileged and dana.role == "admin" and dana.granted_at == days_ago(12)
    [omer] = grants["omer"]
    assert not omer.privileged and omer.role == "write" and omer.granted_at == NOW  # first seen now


def test_commit_event_lists_changed_files_and_uses_canonical_id():
    commit = {
        "sha": "abc123",
        "author": {"login": "dana-l"},
        "commit": {"committer": {"date": iso(2)}, "author": {"date": iso(3)}},
        "files": [{"filename": ".github/workflows/ci.yml"}, {"filename": "src/x.py"}],
        "html_url": "https://github.com/acme/api/commit/abc123",
    }
    e = n.commit_event(REPO, commit, INDEX)
    assert e.kind == GitHubEvent.PUSH and e.actor_id == "dana"
    assert e.timestamp == days_ago(2)  # committer date: when it landed
    assert e.details["files"] == [".github/workflows/ci.yml", "src/x.py"]


def test_commit_event_ignores_untracked_or_unlinked_authors():
    base = {"sha": "x", "commit": {"committer": {"date": iso(1)}}, "files": []}
    assert n.commit_event(REPO, {**base, "author": {"login": "stranger"}}, INDEX) is None
    assert n.commit_event(REPO, {**base, "author": None}, INDEX) is None


def test_approvals_count_latest_state_per_reviewer_excluding_merger():
    reviews = [
        {"user": {"login": "a"}, "state": "APPROVED", "submitted_at": iso(3)},
        {"user": {"login": "b"}, "state": "APPROVED", "submitted_at": iso(3)},
        {"user": {"login": "b"}, "state": "CHANGES_REQUESTED", "submitted_at": iso(2)},
        {"user": {"login": "c"}, "state": "COMMENTED", "submitted_at": iso(2)},
        {"user": {"login": "dana-l"}, "state": "APPROVED", "submitted_at": iso(2)},
    ]
    assert n.approvals(reviews, merger="dana-l") == 1  # only "a"


def test_merge_event_by_tracked_merger():
    pull = {"number": 7, "merged_at": iso(4), "merged_by": {"login": "dana-l"}, "html_url": "u"}
    e = n.merge_event(REPO, pull, [], INDEX)
    assert e.kind == GitHubEvent.PULL_REQUEST_MERGED
    assert e.details == {"number": 7, "approvals": 0}
    assert n.merge_event(REPO, {**pull, "merged_at": None}, [], INDEX) is None
    assert n.merge_event(REPO, {**pull, "merged_by": {"login": "x"}}, [], INDEX) is None


def test_public_event_becomes_visibility_change():
    ev = {"id": "1", "type": "PublicEvent", "actor": {"login": "omer-k"}, "created_at": iso(1)}
    e = n.repo_activity_event(REPO, ev, INDEX, MEMBERS)
    assert e.kind == GitHubEvent.REPO_VISIBILITY_CHANGED
    assert e.details == {"from": "private", "to": "public"}


def test_member_event_marks_outsiders_as_external():
    def member(login):
        return {
            "id": login, "type": "MemberEvent", "actor": {"login": "omer-k"}, "created_at": iso(1),
            "payload": {"action": "added", "member": {"login": login}},
        }

    outside = n.repo_activity_event(REPO, member("freelancer"), INDEX, MEMBERS)
    inside = n.repo_activity_event(REPO, member("colleague"), INDEX, MEMBERS)
    assert outside.details["external"] is True and outside.details["invitee"] == "freelancer"
    assert inside.details["external"] is False


def test_other_event_types_are_ignored():
    ev = {"id": "1", "type": "WatchEvent", "actor": {"login": "omer-k"}, "created_at": iso(1)}
    assert n.repo_activity_event(REPO, ev, INDEX, MEMBERS) is None


def test_email_invitation_counts_as_external():
    inv = {"id": 5, "inviter": {"login": "omer-k"}, "invitee": None, "created_at": iso(1),
           "permissions": "write"}
    e = n.invitation_event(REPO, inv, INDEX, MEMBERS)
    assert e.details["external"] is True and e.details["permission"] == "write"


def test_secret_alert_never_copies_the_secret_value():
    leaked = "AKIA" + "Q" * 16  # built at runtime: the literal never sits in the repo
    alert = {
        "number": 3,
        "created_at": iso(2),
        "secret_type": "aws_access_key_id",
        "secret_type_display_name": "AWS Access Key ID",
        "secret": leaked,
        "resolution": None,
        "html_url": "https://github.com/acme/api/security/secret-scanning/3",
        "repository": {"full_name": REPO},
    }
    e = n.secret_alert_event(alert, "dana-l", INDEX)
    assert e.actor_id == "dana" and e.details["secret_type"] == "AWS Access Key ID"
    assert leaked not in repr(e)
    assert set(e.details) == {"secret_type", "resolution"}
    assert n.secret_alert_event(alert, "stranger", INDEX) is None
    assert n.secret_alert_event(alert, None, INDEX) is None
