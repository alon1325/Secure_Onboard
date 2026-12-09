"""access_above_peers: admin on PEER_ADMIN_MULTIPLIER x more repos than the team baseline.

Baseline = median admin repo count of the *other* team members (see peers.py).
Current state, so dated `now`. One finding per identity.
"""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar import config
from radar.models import Event, Finding, Identity
from radar.peers import admin_repo_count, peer_baseline
from radar.signals._common import grant_url, make_finding

NAME = "access_above_peers"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    count = admin_repo_count(identity)
    baseline = peer_baseline(peers)
    if count < config.PEER_ADMIN_MULTIPLIER * baseline:
        return []
    grants = sorted(identity.admin_grants(), key=lambda g: g.repo)
    return [
        make_finding(
            NAME,
            identity,
            date=now,
            source=identity.source,
            evidence_url=grant_url(grants[0]),
            reason=(
                f"{identity.name} is admin on {count} repositories; others on the "
                f"{identity.team} team typically have {baseline:g}."
            ),
            fix=(
                f"Reduce {identity.name}'s admin rights to the repositories they own "
                f"(team norm: {baseline:g})."
            ),
        )
    ]
