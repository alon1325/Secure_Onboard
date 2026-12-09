"""Small builders shared by tests. Fixed clock so tests never depend on today."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from radar import config
from radar.models import (
    ADMIN_ROLE,
    Action,
    ActionKind,
    Event,
    EventKind,
    Finding,
    Grant,
    Identity,
)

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
            kind=ActionKind.REVIEW_CHANGE,
            identity_id=identity_id,
            description=f"fix {signal}",
            event_ids=(f"{signal}-{age_days}",),
        ),
    )


def identity(
    id: str = "u1",
    team: str = "payments",
    joined_days_ago: float = 20,
    admin_repos: dict[str, float] | None = None,
) -> Identity:
    """admin_repos maps repo name -> days ago the admin grant was made."""
    grants = tuple(
        Grant(repo=repo, role=ADMIN_ROLE, granted_at=days_ago(age))
        for repo, age in (admin_repos or {}).items()
    )
    return Identity(
        id=id,
        name=id.title(),
        team=team,
        joined_at=days_ago(joined_days_ago),
        grants=grants,
    )


def event(
    kind: EventKind,
    age_days: float = 1,
    actor_id: str = "u1",
    repo: str = "acme/api",
    **details,
) -> Event:
    return Event(
        id=f"{kind.value}-{age_days}-{repo}",
        actor_id=actor_id,
        kind=kind,
        timestamp=days_ago(age_days),
        source="github",
        repo=repo,
        url=f"https://github.com/{repo}/events/{kind.value}",
        details=details,
    )
