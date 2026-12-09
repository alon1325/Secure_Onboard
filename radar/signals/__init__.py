"""Signal registry.

Each signal module exposes NAME and
    detect(identity, events, peers, *, now) -> list[Finding]
where `peers` are the other members of the identity's team.
"""

from __future__ import annotations

from datetime import datetime
from typing import Callable, Iterable, Sequence

from radar.models import Event, Finding, Identity
from radar.signals import (
    access_above_peers,
    ci_config_changed,
    early_admin,
    external_access_granted,
    repo_made_public,
    secret_pushed,
    unreviewed_merge,
    unused_admin,
)

Detector = Callable[..., list[Finding]]

ALL_SIGNALS: dict[str, Detector] = {
    m.NAME: m.detect
    for m in (
        secret_pushed,
        repo_made_public,
        external_access_granted,
        ci_config_changed,
        unreviewed_merge,
        early_admin,
        unused_admin,
        access_above_peers,
    )
}


def run_all(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    events = list(events)
    findings: list[Finding] = []
    for detect in ALL_SIGNALS.values():
        findings.extend(detect(identity, events, peers, now=now))
    return sorted(findings, key=lambda f: f.date)
