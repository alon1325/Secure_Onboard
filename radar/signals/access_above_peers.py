"""access_above_peers: admin on PEER_ADMIN_MULTIPLIER x more repos than the team baseline.

Baseline = median admin repo count of the *other* team members (see peers.py).
Never fires below PEER_MIN_ADMIN_REPOS, however small the baseline.
Current state, so dated `now`; `since` is the grant that crossed the line.
One finding per identity.

The proposed fix keeps admin on the repos the person used most recently, as
many as stays under the line, and downgrades the rest.
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Iterable, Sequence

from radar import config
from radar.models import ActionKind, Event, Finding, Identity
from radar.peers import admin_repo_count, peer_baseline
from radar.signals._common import grant_url, make_action, make_finding, repo_list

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
    allowed = math.ceil(threshold) - 1

    grants = identity.admin_grants()
    by_date = sorted(grants, key=lambda g: (g.granted_at, g.repo))
    crossing = by_date[allowed]

    last_used: dict[str, datetime] = {}
    for e in events:
        if e.actor_id == identity.id and e.timestamp <= now:
            last_used[e.repo] = max(e.timestamp, last_used.get(e.repo, e.timestamp))
    repos = sorted({g.repo for g in grants})
    # most recently used first; never-used last; ties by name
    repos.sort(key=lambda r: (r not in last_used, -(last_used[r].timestamp()) if r in last_used else 0))
    keep, drop = repos[:allowed], sorted(repos[allowed:])

    description = f"Downgrade to write access on {repo_list(drop)}"
    description += f", keeping admin on {repo_list(sorted(keep))}." if keep else "."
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
            action=make_action(ActionKind.DOWNGRADE_ADMIN, identity, description, repos=drop),
        )
    ]
