"""Helpers shared by signal modules: lookups, wording, and Finding construction."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar import config
from radar.models import Action, Event, Finding, Grant, Identity


def own_events(identity: Identity, events: Iterable[Event], kind: str) -> list[Event]:
    """Events of one kind performed by this identity, oldest first."""
    mine = [e for e in events if e.actor_id == identity.id and e.kind == kind]
    return sorted(mine, key=lambda e: e.timestamp)


def last_activity(
    identity: Identity, events: Iterable[Event], source: str, now: datetime
) -> dict[str, datetime]:
    """resource -> latest time this identity did anything on it in `source`."""
    last: dict[str, datetime] = {}
    for e in events:
        if e.actor_id == identity.id and e.source == source and e.timestamp <= now:
            if e.resource not in last or e.timestamp > last[e.resource]:
                last[e.resource] = e.timestamp
    return last


def grants_by_source(grants: Iterable[Grant]) -> dict[str, list[Grant]]:
    out: dict[str, list[Grant]] = {}
    for g in grants:
        out.setdefault(g.source, []).append(g)
    return dict(sorted(out.items()))


# --- Wording: reasons are read by people who are not security specialists -------


def short_name(resource: str) -> str:
    """'acme/payments-api' -> 'payments-api'. The org prefix adds nothing for the reader."""
    return resource.rsplit("/", 1)[-1]


def plural(noun: str, n: int) -> str:
    if n == 1:
        return noun
    if noun.endswith("y") and noun[-2:-1] not in "aeiou":
        return noun[:-1] + "ies"
    return noun + "s"


def resource_list(
    resources: Sequence[str],
    resource_type: str = "resource",
    limit: int = config.REASON_MAX_LISTED,
) -> str:
    """'a', 'a, b and c', or '6 repositories: a, b, c and 3 more'."""
    names = [short_name(r) for r in resources]
    if len(names) <= 1:
        return "".join(names)
    if len(names) <= limit:
        return f"{', '.join(names[:-1])} and {names[-1]}"
    head = ", ".join(names[:limit])
    return f"{len(names)} {plural(resource_type, len(names))}: {head} and {len(names) - limit} more"


def fmt_date(d: datetime) -> str:
    return f"{d.day} {d:%b %Y}"


# --- Construction ------------------------------------------------------------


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
    kind: str,
    source: str,
    identity: Identity,
    description: str,
    *,
    resources: Iterable[str] = (),
    drops_privilege: Iterable[str] = (),
    event_ids: Iterable[str] = (),
    subject: str = "",
) -> Action:
    drops = tuple(drops_privilege)
    return Action(
        kind=kind,
        source=source,
        identity_id=identity.id,
        description=description,
        resources=tuple(resources) or drops,
        drops_privilege=drops,
        event_ids=tuple(event_ids),
        subject=subject,
    )


def event_action(kind: str, identity: Identity, e: Event, description: str, **kw) -> Action:
    """An action that resolves one event's finding."""
    return make_action(
        kind, e.source, identity, description, resources=[e.resource], event_ids=[e.id], **kw
    )
