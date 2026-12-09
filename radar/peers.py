"""Team baselines: what is normal admin access for someone on this team?"""

from __future__ import annotations

from statistics import median
from typing import Iterable, Sequence

from radar import config
from radar.models import Identity


def team_peers(identity: Identity, everyone: Iterable[Identity]) -> list[Identity]:
    """The other members of this identity's team (never the identity itself)."""
    return [p for p in everyone if p.team == identity.team and p.id != identity.id]


def admin_repo_count(identity: Identity) -> int:
    return len({g.repo for g in identity.admin_grants()})


def peer_baseline(peers: Sequence[Identity]) -> float:
    """Median admin repo count of the peers, floored so an all-zero team
    doesn't make a single admin grant look like an outlier."""
    if not peers:
        return float(config.PEER_MEDIAN_FLOOR)
    return max(float(config.PEER_MEDIAN_FLOOR), float(median(admin_repo_count(p) for p in peers)))


def team_medians(everyone: Iterable[Identity]) -> dict[str, float]:
    """Raw median admin repo count per team (whole team, no floor), for reporting."""
    by_team: dict[str, list[int]] = {}
    for p in everyone:
        by_team.setdefault(p.team, []).append(admin_repo_count(p))
    return {team: float(median(counts)) for team, counts in sorted(by_team.items())}
