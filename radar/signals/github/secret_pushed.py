"""secret_pushed: a secret-scanning alert on a commit this person pushed."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import Event, Finding, Identity
from radar.signals._common import event_action, make_finding, own_events, short_name
from radar.sources.github.vocab import GitHubAction, GitHubEvent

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
    for e in own_events(identity, events, GitHubEvent.SECRET_SCANNING_ALERT):
        if e.details.get("resolution") in _DISMISSED:
            continue
        secret_type = e.details.get("secret_type") or "secret"
        repo = short_name(e.resource)
        findings.append(
            make_finding(
                NAME,
                identity,
                date=e.timestamp,
                source=e.source,
                evidence_url=e.url,
                reason=(
                    f"{identity.name} pushed {article(secret_type)} to {repo}. "
                    "Anyone who can read the repository's history can use it."
                ),
                action=event_action(
                    GitHubAction.ROTATE_SECRET,
                    identity,
                    e,
                    f"Revoke and replace the {secret_type}, then remove it from {repo}'s history.",
                ),
            )
        )
    return findings
