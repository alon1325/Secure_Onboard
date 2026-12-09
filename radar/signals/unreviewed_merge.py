"""unreviewed_merge: this person merged a pull request that had no approving review."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import Event, EventKind, Finding, Identity
from radar.signals._common import make_finding, own_events

NAME = "unreviewed_merge"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    findings = []
    for e in own_events(identity, events, EventKind.PULL_REQUEST_MERGED):
        if e.details.get("approvals", 0) > 0:
            continue
        number = e.details.get("number")
        pr = f"pull request #{number}" if number is not None else "a pull request"
        findings.append(
            make_finding(
                NAME,
                identity,
                date=e.timestamp,
                source=e.source,
                evidence_url=e.url,
                reason=f"{identity.name} merged {pr} into {e.repo} without anyone reviewing it.",
                fix=f"Get a retroactive review of {pr} and turn on required reviews for {e.repo}.",
            )
        )
    return findings
