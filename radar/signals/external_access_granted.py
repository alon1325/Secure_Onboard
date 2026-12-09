"""external_access_granted: this person invited someone outside the org to a repository."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import Event, EventKind, Finding, Identity
from radar.signals._common import make_finding, own_events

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
                    f"{identity.name} gave {invitee}, who is not in the company, "
                    f"{permission} access to {e.repo}."
                ),
                fix=f"Remove {invitee} from {e.repo} unless the access is approved.",
            )
        )
    return findings
