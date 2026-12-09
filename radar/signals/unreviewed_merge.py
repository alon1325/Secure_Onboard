"""unreviewed_merge: this person merged a pull request that had no approving review."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import ActionKind, Event, EventKind, Finding, Identity
from radar.signals._common import make_action, make_finding, own_events, short_repo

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
                reason=(
                    f"{identity.name} merged {pr} into {short_repo(e.repo)} with no approving "
                    "review. No one else checked the code before it went in."
                ),
                action=make_action(
                    ActionKind.REVIEW_CHANGE,
                    identity,
                    f"Get a review of {pr} after the fact and require reviews on "
                    f"{short_repo(e.repo)}.",
                    repos=[e.repo],
                    event_ids=[e.id],
                ),
            )
        )
    return findings
