"""access_above_peers: privileged on PEER_ADMIN_MULTIPLIER x more resources than the team baseline.

Per source: baseline = median privileged count of the *other* team members in
that source (see peers.py). Never fires below PEER_MIN_ADMIN_REPOS, however
small the baseline. Current state, so dated `now`; `since` is the grant that
crossed the line. One finding per identity per source.

The proposed fix keeps admin on the resources the person used most recently,
as many as stays under the line, and removes the rest.
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Iterable, Sequence

from radar import config
from radar.models import Event, Finding, Identity, revoke_privilege_kind
from radar.peers import peer_baseline
from radar.signals._common import (
    grants_by_source,
    last_activity,
    make_action,
    make_finding,
    plural,
    resource_list,
)

NAME = "access_above_peers"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    events = list(events)
    findings = []
    for source, grants in grants_by_source(identity.privileged_grants()).items():
        resources = sorted({g.resource for g in grants})
        count = len(resources)
        baseline = peer_baseline(peers, source)
        threshold = max(config.PEER_ADMIN_MULTIPLIER * baseline, config.PEER_MIN_ADMIN_REPOS)
        if count < threshold:
            continue
        allowed = math.ceil(threshold) - 1
        crossing = sorted(grants, key=lambda g: (g.granted_at, g.resource))[allowed]
        noun = grants[0].resource_type

        last_used = last_activity(identity, events, source, now)
        # most recently used first; never-used last; ties keep name order
        ranked = sorted(
            resources,
            key=lambda r: (r not in last_used, -last_used[r].timestamp() if r in last_used else 0),
        )
        keep, drop = sorted(ranked[:allowed]), sorted(ranked[allowed:])

        description = f"Remove admin rights on {resource_list(drop, noun)}"
        description += f", keeping admin on {resource_list(keep, noun)}." if keep else "."
        findings.append(
            make_finding(
                NAME,
                identity,
                date=now,
                since=crossing.granted_at,
                source=source,
                evidence_url=crossing.url,
                reason=(
                    f"{identity.name} is admin on {count} {plural(noun, count)}; others on the "
                    f"{identity.team} team typically have {baseline:g}. More admin rights mean "
                    "a mistake or a stolen account reaches further."
                ),
                action=make_action(
                    revoke_privilege_kind(source),
                    source,
                    identity,
                    description,
                    drops_privilege=drop,
                ),
            )
        )
    return findings
