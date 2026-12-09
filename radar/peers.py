"""Team baselines: what is normal privileged access for someone on this team?

Counts are per source: admin on 3 GitHub repos and admin on 3 AWS accounts
are different things and are never added together.
"""

from __future__ import annotations

from statistics import median
from typing import Iterable, Sequence

from radar import config
from radar.models import Identity


def team_peers(identity: Identity, everyone: Iterable[Identity]) -> list[Identity]:
    """The other members of this identity's team (never the identity itself)."""
    return [p for p in everyone if p.team == identity.team and p.id != identity.id]


def privileged_count(identity: Identity, source: str) -> int:
    return len({g.resource for g in identity.privileged_grants(source)})


def peer_baseline(peers: Sequence[Identity], source: str) -> float:
    """Median privileged count of the peers in one source, floored so an all-zero
    team doesn't make a single admin grant look like an outlier."""
    if not peers:
        return float(config.PEER_MEDIAN_FLOOR)
    counts = [privileged_count(p, source) for p in peers]
    return max(float(config.PEER_MEDIAN_FLOOR), float(median(counts)))


def team_medians(everyone: Iterable[Identity], source: str) -> dict[str, float]:
    """Raw median privileged count per team in one source (no floor), for reporting."""
    by_team: dict[str, list[int]] = {}
    for p in everyone:
        by_team.setdefault(p.team, []).append(privileged_count(p, source))
    return {team: float(median(counts)) for team, counts in sorted(by_team.items())}
