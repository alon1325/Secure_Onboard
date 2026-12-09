"""repo_made_public: this person changed a repository from private/internal to public."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import Event, EventKind, Finding, Identity
from radar.signals._common import make_finding, own_events, short_repo

NAME = "repo_made_public"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    findings = []
    for e in own_events(identity, events, EventKind.REPO_VISIBILITY_CHANGED):
        if e.details.get("to") != "public" or e.details.get("from") == "public":
            continue
        findings.append(
            make_finding(
                NAME,
                identity,
                date=e.timestamp,
                source=e.source,
                evidence_url=e.url,
                reason=(
                    f"{identity.name} made {short_repo(e.repo)} public. "
                    "Its code and full history are now visible to anyone on the internet."
                ),
                fix=f"Set {short_repo(e.repo)} back to private and check what was exposed.",
            )
        )
    return findings
