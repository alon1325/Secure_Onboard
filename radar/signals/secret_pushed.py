"""secret_pushed: a secret-scanning alert on a commit this person pushed."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import ActionKind, Event, EventKind, Finding, Identity
from radar.signals._common import make_action, make_finding, own_events, short_repo

NAME = "secret_pushed"

# Alerts closed with these resolutions were not real leaks.
_DISMISSED = {"false_positive", "used_in_tests"}


def article(noun: str) -> str:
    return f"an {noun}" if noun[:1].lower() in "aeiou" else f"a {noun}"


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
        secret_type = e.details.get("secret_type") or "secret"
        findings.append(
            make_finding(
                NAME,
                identity,
                date=e.timestamp,
                source=e.source,
                evidence_url=e.url,
                reason=(
                    f"{identity.name} pushed {article(secret_type)} to {short_repo(e.repo)}. "
                    "Anyone who can read the repository's history can use it."
                ),
                action=make_action(
                    ActionKind.ROTATE_SECRET,
                    identity,
                    f"Revoke and replace the {secret_type}, then remove it from "
                    f"{short_repo(e.repo)}'s history.",
                    repos=[e.repo],
                    event_ids=[e.id],
                ),
            )
        )
    return findings
