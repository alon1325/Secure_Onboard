"""access_above_peers: admin on PEER_ADMIN_MULTIPLIER x more repos than the team baseline.

Baseline = median admin repo count of the *other* team members (see peers.py).
Never fires below PEER_MIN_ADMIN_REPOS, however small the baseline.
Current state, so dated `now`; `since` is the grant that crossed the line.
One finding per identity.
"""

from __future__ import annotations

import math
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
    threshold = max(config.PEER_ADMIN_MULTIPLIER * baseline, config.PEER_MIN_ADMIN_REPOS)
    if count < threshold:
        return []
    by_date = sorted(identity.admin_grants(), key=lambda g: (g.granted_at, g.repo))
    crossing = by_date[max(0, math.ceil(threshold) - 1)]
    return [
        make_finding(
            NAME,
            identity,
            date=now,
            since=crossing.granted_at,
            source=identity.source,
            evidence_url=grant_url(crossing),
            reason=(
                f"{identity.name} is admin on {count} repositories; others on the "
                f"{identity.team} team typically have {baseline:g}. More admin rights mean "
                "a mistake or a stolen account reaches further."
            ),
            fix=f"Cut admin rights back to the team norm of {baseline:g}.",
        )
    ]
