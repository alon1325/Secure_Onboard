"""early_admin: admin rights granted within the first EARLY_ADMIN_DAYS after joining.

One finding per identity, listing every early admin repo, so six early grants
count once rather than six times. Dated at the most recent early grant.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Iterable, Sequence

from radar import config
from radar.models import Event, Finding, Identity
from radar.signals._common import grant_url, make_finding

NAME = "early_admin"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    cutoff = identity.joined_at + timedelta(days=config.EARLY_ADMIN_DAYS)
    early = sorted(
        (g for g in identity.admin_grants() if g.granted_at < cutoff),
        key=lambda g: g.granted_at,
    )
    if not early:
        return []
    latest = early[-1]
    repos = ", ".join(g.repo for g in early)
    return [
        make_finding(
            NAME,
            identity,
            date=latest.granted_at,
            source=identity.source,
            evidence_url=grant_url(latest),
            reason=(
                f"{identity.name} got admin rights on {repos} within their first "
                f"{config.EARLY_ADMIN_DAYS} days, before they could need them."
            ),
            fix=f"Downgrade {identity.name} to write access on {repos} until admin is justified.",
        )
    ]
