"""external_access_granted: this person invited someone outside the org to a repository."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import ActionKind, Event, EventKind, Finding, Identity
from radar.signals._common import make_action, make_finding, own_events, short_repo

NAME = "external_access_granted"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    findings = []
    for e in own_events(identity, events, EventKind.COLLABORATOR_INVITED):
        if not e.details.get("external"):
            continue
        invitee = e.details.get("invitee", "an outside account")
        permission = e.details.get("permission", "access")
        findings.append(
            make_finding(
                NAME,
                identity,
                date=e.timestamp,
                source=e.source,
                evidence_url=e.url,
                reason=(
                    f"{identity.name} gave {invitee}, an account outside the company, "
                    f"{permission} access to {short_repo(e.repo)}. "
                    "Outside accounts are not covered by company offboarding."
                ),
                action=make_action(
                    ActionKind.REMOVE_COLLABORATOR,
                    identity,
                    f"Remove {invitee} from {short_repo(e.repo)} unless the access is approved.",
                    repos=[e.repo],
                    event_ids=[e.id],
                    subject=invitee,
                ),
            )
        )
    return findings
