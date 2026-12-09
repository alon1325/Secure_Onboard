"""external_access_granted: this person gave someone outside the org access to a repository."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar.models import Event, Finding, Identity
from radar.signals._common import event_action, make_finding, own_events, short_name
from radar.sources.github.vocab import GitHubAction, GitHubEvent

NAME = "external_access_granted"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    findings = []
    for e in own_events(identity, events, GitHubEvent.COLLABORATOR_ADDED):
        if not e.details.get("external"):
            continue
        invitee = e.details.get("invitee") or "an outside account"
        permission = e.details.get("permission")
        access = f"{permission} access" if permission else "access"
        repo = short_name(e.resource)
        findings.append(
            make_finding(
                NAME,
                identity,
                date=e.timestamp,
                source=e.source,
                evidence_url=e.url,
                reason=(
                    f"{identity.name} gave {invitee}, an account outside the company, "
                    f"{access} to {repo}. "
                    "Outside accounts are not covered by company offboarding."
                ),
                action=event_action(
                    GitHubAction.REMOVE_COLLABORATOR,
                    identity,
                    e,
                    f"Remove {invitee} from {repo} unless the access is approved.",
                    subject=invitee,
                ),
            )
        )
    return findings
