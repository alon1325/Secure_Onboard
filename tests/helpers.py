"""Small builders shared by tests. Fixed clock so tests never depend on today."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from radar import config
from radar.models import Action, Event, Finding, Grant, Identity
from radar.sources.github.vocab import GitHubAction

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def days_ago(n: float) -> datetime:
    return NOW - timedelta(days=n)


def finding(
    signal: str,
    age_days: float = 1,
    identity_id: str = "u1",
    action: Action | None = None,
) -> Finding:
    """By default each finding gets its own action, so findings are independent."""
    return Finding(
        signal=signal,
        identity_id=identity_id,
        severity=config.SIGNAL_SEVERITY[signal],
        date=days_ago(age_days),
        source="github",
        evidence_url=f"https://example.test/{signal}",
        reason="test",
        action=action
        or Action(
            kind=GitHubAction.REVIEW_CHANGE,
            source="github",
            identity_id=identity_id,
            description=f"fix {signal}",
            event_ids=(f"{signal}-{age_days}",),
        ),
    )


def admin_grant(resource: str, age_days: float, source: str = "github") -> Grant:
    return Grant(
        source=source,
        resource=resource,
        role="admin",
        privileged=True,
        granted_at=days_ago(age_days),
        resource_type="repository" if source == "github" else "account",
        url=f"https://example.test/{source}/{resource}",
    )


def identity(
    id: str = "u1",
    team: str = "payments",
    joined_days_ago: float = 20,
    admin_repos: dict[str, float] | None = None,
    grants: tuple[Grant, ...] = (),
) -> Identity:
    """admin_repos maps GitHub repo name -> days ago the admin grant was made."""
    github = tuple(admin_grant(repo, age) for repo, age in (admin_repos or {}).items())
    return Identity(
        id=id,
        name=id.title(),
        team=team,
        joined_at=days_ago(joined_days_ago),
        accounts={"github": id},
        grants=github + grants,
    )


def event(
    kind: str,
    age_days: float = 1,
    actor_id: str = "u1",
    repo: str = "acme/api",
    source: str = "github",
    **details,
) -> Event:
    return Event(
        id=f"{kind}-{age_days}-{repo}",
        actor_id=actor_id,
        kind=kind,
        timestamp=days_ago(age_days),
        source=source,
        resource=repo,
        url=f"https://example.test/{repo}/events/{kind}",
        details=details,
    )
