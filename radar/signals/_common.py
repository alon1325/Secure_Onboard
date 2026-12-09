"""Helpers shared by signal modules."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable

from radar import config
from radar.models import Event, EventKind, Finding, Grant, Identity


def grant_url(grant: Grant) -> str:
    return grant.url or f"https://github.com/{grant.repo}/settings/access"


def own_events(identity: Identity, events: Iterable[Event], kind: EventKind) -> list[Event]:
    """Events of one kind performed by this identity, oldest first."""
    mine = [e for e in events if e.actor_id == identity.id and e.kind == kind]
    return sorted(mine, key=lambda e: e.timestamp)


def make_finding(
    signal: str,
    identity: Identity,
    *,
    date: datetime,
    source: str,
    evidence_url: str,
    reason: str,
    fix: str,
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
        fix=fix,
    )
