"""early_admin: admin rights granted within the first EARLY_ADMIN_DAYS after joining.

One finding per identity, listing every early admin repo, so six early grants
count once rather than six times. Dated at the most recent early grant;
`since` is the first one.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Iterable, Sequence

from radar import config
from radar.models import ActionKind, Event, Finding, Identity
from radar.signals._common import grant_url, make_action, make_finding, repo_list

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
        key=lambda g: (g.granted_at, g.repo),
    )
    if not early:
        return []
    latest = early[-1]
    repos = [g.repo for g in early]
    return [
        make_finding(
            NAME,
            identity,
            date=latest.granted_at,
            since=early[0].granted_at,
            source=identity.source,
            evidence_url=grant_url(latest),
            reason=(
                f"{identity.name} got admin rights on {repo_list(repos)} in their first "
                f"{config.EARLY_ADMIN_DAYS} days. New hires rarely need admin that early."
            ),
            action=make_action(
                ActionKind.DOWNGRADE_ADMIN,
                identity,
                f"Downgrade to write access on {repo_list(repos)} until admin is justified.",
                repos=repos,
            ),
        )
    ]
