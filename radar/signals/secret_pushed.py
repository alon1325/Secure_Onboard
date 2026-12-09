"""secret_pushed: a secret-scanning alert on a commit this person pushed."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import Event, EventKind, Finding, Identity
from radar.signals._common import make_finding, own_events

NAME = "secret_pushed"

# Alerts closed with these resolutions were not real leaks.
_DISMISSED = {"false_positive", "used_in_tests"}


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    findings = []
    for e in own_events(identity, events, EventKind.SECRET_SCANNING_ALERT):
        if e.details.get("resolution") in _DISMISSED:
            continue
        secret_type = e.details.get("secret_type", "a secret")
        findings.append(
            make_finding(
                NAME,
                identity,
                date=e.timestamp,
                source=e.source,
                evidence_url=e.url,
                reason=(
                    f"{identity.name} pushed {secret_type} into {e.repo}. "
                    "Anyone who can read the repository history can use it."
                ),
                fix=f"Revoke and rotate the leaked {secret_type}, then purge it from {e.repo} history.",
            )
        )
    return findings
