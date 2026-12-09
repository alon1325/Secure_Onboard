"""unreviewed_merge: this person merged a pull request that had no approving review."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import Event, Finding, Identity
from radar.signals._common import event_action, make_finding, own_events, short_name
from radar.sources.github.vocab import GitHubAction, GitHubEvent

NAME = "unreviewed_merge"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    findings = []
    for e in own_events(identity, events, GitHubEvent.PULL_REQUEST_MERGED):
        if e.details.get("approvals", 0) > 0:
            continue
        number = e.details.get("number")
        pr = f"pull request #{number}" if number is not None else "a pull request"
        repo = short_name(e.resource)
        findings.append(
            make_finding(
                NAME,
                identity,
                date=e.timestamp,
                source=e.source,
                evidence_url=e.url,
                reason=(
                    f"{identity.name} merged {pr} into {repo} with no approving "
                    "review. No one else checked the code before it went in."
                ),
                action=event_action(
                    GitHubAction.REVIEW_CHANGE,
                    identity,
                    e,
                    f"Get a review of {pr} after the fact and require reviews on {repo}.",
                ),
            )
        )
    return findings
