"""repo_made_public: this person changed a repository from private/internal to public."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import Event, Finding, Identity
from radar.signals._common import event_action, make_finding, own_events, short_name
from radar.sources.github.vocab import GitHubAction, GitHubEvent

NAME = "repo_made_public"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    findings = []
    for e in own_events(identity, events, GitHubEvent.REPO_VISIBILITY_CHANGED):
        if e.details.get("to") != "public" or e.details.get("from") == "public":
            continue
        repo = short_name(e.resource)
        findings.append(
            make_finding(
                NAME,
                identity,
                date=e.timestamp,
                source=e.source,
                evidence_url=e.url,
                reason=(
                    f"{identity.name} made {repo} public. "
                    "Its code and full history are now visible to anyone on the internet."
                ),
                action=event_action(
                    GitHubAction.MAKE_PRIVATE,
                    identity,
                    e,
                    f"Set {repo} back to private and check what was exposed.",
                ),
            )
        )
    return findings
