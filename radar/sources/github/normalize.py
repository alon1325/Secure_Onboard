"""Pure functions: GitHub REST payloads -> normalized Grants and Events.

`index` maps a lowercase GitHub login to the canonical identity id (from the
roster). Anything done by someone not in the index is ignored: we only
track new hires.

Data minimization (CLAUDE.md): only the fields signals need are copied.
Secret-scanning alerts carry the leaked value in `secret`; it is never read.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable, Mapping

from radar.models import Event, Grant
from radar.sources.github.vocab import RESOURCE_TYPE, SOURCE, GitHubEvent, is_privileged

# GitHub permission flags, strongest first, and the role name each implies.
_ROLES = (("admin", "admin"), ("maintain", "maintain"), ("push", "write"), ("triage", "triage"), ("pull", "read"))


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def login_of(obj: Mapping[str, Any] | None) -> str | None:
    login = (obj or {}).get("login")
    return login.lower() if isinstance(login, str) else None


def member_logins(members: Iterable[Mapping[str, Any]]) -> frozenset[str]:
    return frozenset(filter(None, (login_of(m) for m in members)))


def role_of(collaborator: Mapping[str, Any]) -> str:
    perms = collaborator.get("permissions") or {}
    for flag, role in _ROLES:
        if perms.get(flag):
            return role
    return str(collaborator.get("role_name") or "none")


def grant_key(repo: str, login: str, role: str) -> str:
    return f"{SOURCE}:{repo}:{login}:{role}"


def collaborator_grants(
    repo: str,
    collaborators: Iterable[Mapping[str, Any]],
    index: Mapping[str, str],
    first_seen: Mapping[str, datetime],
    now: datetime,
) -> dict[str, list[Grant]]:
    """Grants held by tracked people on one repo.

    GitHub does not say when access was granted, so `granted_at` is the first
    time Radar saw this login with this role on this repo (from `first_seen`),
    or `now` if this is the first time.
    """
    out: dict[str, list[Grant]] = {}
    for c in collaborators:
        login = login_of(c)
        if login not in index:
            continue
        role = role_of(c)
        out.setdefault(index[login], []).append(
            Grant(
                source=SOURCE,
                resource=repo,
                role=role,
                privileged=is_privileged(role),
                granted_at=first_seen.get(grant_key(repo, login, role), now),
                resource_type=RESOURCE_TYPE,
                url=f"https://github.com/{repo}/settings/access",
            )
        )
    return out


def commit_event(repo: str, commit: Mapping[str, Any], index: Mapping[str, str]) -> Event | None:
    """A pushed commit, with the list of files it changed."""
    login = login_of(commit.get("author"))
    if login not in index:
        return None
    meta = commit.get("commit") or {}
    when = (meta.get("committer") or {}).get("date") or (meta.get("author") or {}).get("date")
    sha = str(commit.get("sha", ""))
    return Event(
        id=f"{SOURCE}:{repo}:commit:{sha}",
        actor_id=index[login],
        kind=GitHubEvent.PUSH,
        timestamp=parse_time(when),
        source=SOURCE,
        resource=repo,
        url=str(commit.get("html_url") or f"https://github.com/{repo}/commit/{sha}"),
        details={"sha": sha, "files": [str(f.get("filename")) for f in commit.get("files") or []]},
    )


def approvals(reviews: Iterable[Mapping[str, Any]], merger: str | None) -> int:
    """Distinct reviewers (other than the merger) whose latest review approves."""
    latest: dict[str, str] = {}
    for r in sorted(reviews, key=lambda r: r.get("submitted_at") or ""):
        who = login_of(r.get("user"))
        state = r.get("state")
        if who and who != merger and state in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            latest[who] = state
    return sum(1 for s in latest.values() if s == "APPROVED")


def merge_event(
    repo: str,
    pull: Mapping[str, Any],
    reviews: Iterable[Mapping[str, Any]],
    index: Mapping[str, str],
) -> Event | None:
    merger = login_of(pull.get("merged_by"))
    if not pull.get("merged_at") or merger not in index:
        return None
    number = pull.get("number")
    return Event(
        id=f"{SOURCE}:{repo}:pr:{number}:merged",
        actor_id=index[merger],
        kind=GitHubEvent.PULL_REQUEST_MERGED,
        timestamp=parse_time(pull["merged_at"]),
        source=SOURCE,
        resource=repo,
        url=str(pull.get("html_url") or f"https://github.com/{repo}/pull/{number}"),
        details={"number": number, "approvals": approvals(reviews, merger)},
    )


def repo_activity_event(
    repo: str,
    event: Mapping[str, Any],
    index: Mapping[str, str],
    members: frozenset[str],
) -> Event | None:
    """PublicEvent (made public) and MemberEvent (collaborator added) from the repo event feed."""
    actor = login_of(event.get("actor"))
    if actor not in index:
        return None
    kind = event.get("type")
    base = dict(
        actor_id=index[actor],
        timestamp=parse_time(event["created_at"]),
        source=SOURCE,
        resource=repo,
    )
    if kind == "PublicEvent":
        return Event(
            id=f"{SOURCE}:{repo}:event:{event.get('id')}",
            kind=GitHubEvent.REPO_VISIBILITY_CHANGED,
            url=f"https://github.com/{repo}/settings",
            details={"from": "private", "to": "public"},
            **base,
        )
    payload = event.get("payload") or {}
    if kind == "MemberEvent" and payload.get("action") == "added":
        invitee = login_of(payload.get("member"))
        if not invitee:
            return None
        return Event(
            id=f"{SOURCE}:{repo}:event:{event.get('id')}",
            kind=GitHubEvent.COLLABORATOR_ADDED,
            url=f"https://github.com/{repo}/settings/access",
            details={"invitee": invitee, "external": invitee not in members, "permission": None},
            **base,
        )
    return None


def invitation_event(
    repo: str,
    invitation: Mapping[str, Any],
    index: Mapping[str, str],
    members: frozenset[str],
) -> Event | None:
    """A pending repository invitation sent by a tracked person."""
    inviter = login_of(invitation.get("inviter"))
    if inviter not in index:
        return None
    invitee = login_of(invitation.get("invitee")) or "an email invitation"
    return Event(
        id=f"{SOURCE}:{repo}:invitation:{invitation.get('id')}",
        actor_id=index[inviter],
        kind=GitHubEvent.COLLABORATOR_ADDED,
        timestamp=parse_time(invitation["created_at"]),
        source=SOURCE,
        resource=repo,
        url=str(invitation.get("html_url") or f"https://github.com/{repo}/invitations"),
        details={
            "invitee": invitee,
            "external": invitee not in members,
            "permission": invitation.get("permissions"),
        },
    )


def secret_alert_event(
    alert: Mapping[str, Any],
    pusher_login: str | None,
    index: Mapping[str, str],
) -> Event | None:
    """A secret-scanning alert, attributed to whoever pushed the commit.

    Copies only number, type, resolution, repo, time and URL. Never `secret`.
    """
    login = (pusher_login or "").lower()
    if login not in index:
        return None
    repo = str((alert.get("repository") or {}).get("full_name", ""))
    number = alert.get("number")
    return Event(
        id=f"{SOURCE}:{repo}:secret-alert:{number}",
        actor_id=index[login],
        kind=GitHubEvent.SECRET_SCANNING_ALERT,
        timestamp=parse_time(alert["created_at"]),
        source=SOURCE,
        resource=repo,
        url=str(alert.get("html_url") or f"https://github.com/{repo}/security/secret-scanning/{number}"),
        details={
            "secret_type": alert.get("secret_type_display_name") or alert.get("secret_type"),
            "resolution": alert.get("resolution"),
        },
    )
