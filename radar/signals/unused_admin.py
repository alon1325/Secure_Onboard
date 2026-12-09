"""unused_admin: admin rights held UNUSED_ADMIN_DAYS+ with no activity on that repo.

This describes a current state, so the finding is dated `now`: it keeps
counting for as long as the unused access exists. One finding per identity.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Iterable, Sequence

from radar import config
from radar.models import Event, Finding, Identity
from radar.signals._common import grant_url, make_finding

NAME = "unused_admin"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    period = timedelta(days=config.UNUSED_ADMIN_DAYS)
    since = now - period
    active_repos = {
        e.repo for e in events if e.actor_id == identity.id and since <= e.timestamp <= now
    }
    unused = sorted(
        (
            g
            for g in identity.admin_grants()
            if now - g.granted_at >= period and g.repo not in active_repos
        ),
        key=lambda g: g.repo,
    )
    if not unused:
        return []
    repos = ", ".join(g.repo for g in unused)
    return [
        make_finding(
            NAME,
            identity,
            date=now,
            source=identity.source,
            evidence_url=grant_url(unused[0]),
            reason=(
                f"{identity.name} has admin rights on {repos} but has not done anything "
                f"there in {config.UNUSED_ADMIN_DAYS} days."
            ),
            fix=f"Remove {identity.name}'s admin rights on {repos}.",
        )
    ]
