"""unused_admin: admin rights held UNUSED_ADMIN_DAYS+ with no activity on that repo.

This describes a current state, so the finding is dated `now`: it keeps
counting for as long as the unused access exists. `since` is the last time
any of the listed repos was used (or granted, if never used), so "none of
these used since <since>" is true. One finding per identity.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Iterable, Sequence

from radar import config
from radar.models import ActionKind, Event, Finding, Identity
from radar.signals._common import fmt_date, grant_url, make_action, make_finding, repo_list

NAME = "unused_admin"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    period = timedelta(days=config.UNUSED_ADMIN_DAYS)
    last_used: dict[str, datetime] = {}
    for e in events:
        if e.actor_id == identity.id and e.timestamp <= now:
            if e.repo not in last_used or e.timestamp > last_used[e.repo]:
                last_used[e.repo] = e.timestamp

    unused = []
    for g in identity.admin_grants():
        last = last_used.get(g.repo)
        held_long_enough = now - g.granted_at >= period
        idle_long_enough = last is None or now - last > period
        if held_long_enough and idle_long_enough:
            unused.append((g, max(g.granted_at, last or g.granted_at)))
    if not unused:
        return []

    unused.sort(key=lambda pair: pair[0].repo)
    since = max(idle for _, idle in unused)
    repos = [g.repo for g, _ in unused]
    return [
        make_finding(
            NAME,
            identity,
            date=now,
            since=since,
            source=identity.source,
            evidence_url=grant_url(unused[0][0]),
            reason=(
                f"{identity.name} has admin rights on {repo_list(repos)} but has not "
                f"used them since {fmt_date(since)}. Unused admin rights add risk for no benefit."
            ),
            action=make_action(
                ActionKind.DOWNGRADE_ADMIN,
                identity,
                f"Downgrade to write access on {repo_list(repos)}.",
                repos=repos,
            ),
        )
    ]
