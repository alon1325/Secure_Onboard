"""Helpers shared by signal modules: lookups, wording, and Finding construction."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar import config
from radar.models import Action, ActionKind, Event, EventKind, Finding, Grant, Identity


def grant_url(grant: Grant) -> str:
    return grant.url or f"https://github.com/{grant.repo}/settings/access"


def own_events(identity: Identity, events: Iterable[Event], kind: EventKind) -> list[Event]:
    """Events of one kind performed by this identity, oldest first."""
    mine = [e for e in events if e.actor_id == identity.id and e.kind == kind]
    return sorted(mine, key=lambda e: e.timestamp)


# --- Wording: reasons are read by people who are not security specialists -------


def short_repo(repo: str) -> str:
    """'acme/payments-api' -> 'payments-api'. The org name adds nothing for the reader."""
    return repo.rsplit("/", 1)[-1]


def repo_list(repos: Sequence[str], limit: int = config.REASON_MAX_LISTED) -> str:
    """'a', 'a, b and c', or '6 repositories: a, b, c and 3 more'."""
    names = [short_repo(r) for r in repos]
    if len(names) <= 1:
        return "".join(names)
    if len(names) <= limit:
        return f"{', '.join(names[:-1])} and {names[-1]}"
    return f"{len(names)} repositories: {', '.join(names[:limit])} and {len(names) - limit} more"


def fmt_date(d: datetime) -> str:
    return f"{d.day} {d:%b %Y}"


def make_finding(
    signal: str,
    identity: Identity,
    *,
    date: datetime,
    source: str,
    evidence_url: str,
    reason: str,
    action: Action,
    since: datetime | None = None,
) -> Finding:
    """Build a Finding; severity always comes from config, never from the caller."""
    return Finding(
        signal=signal,
        identity_id=identity.id,
        severity=config.SIGNAL_SEVERITY[signal],
        date=date,
        source=source,
        evidence_url=evidence_url,
        reason=reason,
        action=action,
        since=since,
    )


def make_action(
    kind: ActionKind,
    identity: Identity,
    description: str,
    *,
    repos: Iterable[str] = (),
    event_ids: Iterable[str] = (),
    subject: str = "",
) -> Action:
    return Action(
        kind=kind,
        identity_id=identity.id,
        description=description,
        repos=tuple(repos),
        event_ids=tuple(event_ids),
        subject=subject,
    )
