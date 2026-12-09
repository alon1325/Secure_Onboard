"""unused_admin: privileged access held UNUSED_ADMIN_DAYS+ with no activity on that resource.

Works for any source whose events carry the resource they touched. This
describes a current state, so the finding is dated `now`: it keeps counting
for as long as the unused access exists. `since` is the last time any of the
listed resources was used (or granted, if never used), so "none of these used
since <since>" is true. One finding per identity per source.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Iterable, Sequence

from radar import config
from radar.models import Event, Finding, Identity, revoke_privilege_kind
from radar.signals._common import (
    fmt_date,
    grants_by_source,
    last_activity,
    make_action,
    make_finding,
    resource_list,
)

NAME = "unused_admin"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    events = list(events)
    period = timedelta(days=config.UNUSED_ADMIN_DAYS)
    findings = []
    for source, grants in grants_by_source(identity.privileged_grants()).items():
        last_used = last_activity(identity, events, source, now)
        unused = []
        for g in grants:
            last = last_used.get(g.resource)
            held_long_enough = now - g.granted_at >= period
            idle_long_enough = last is None or now - last > period
            if held_long_enough and idle_long_enough:
                unused.append((g, max(g.granted_at, last or g.granted_at)))
        if not unused:
            continue

        unused.sort(key=lambda pair: pair[0].resource)
        since = max(idle for _, idle in unused)
        resources = [g.resource for g, _ in unused]
        listed = resource_list(resources, unused[0][0].resource_type)
        findings.append(
            make_finding(
                NAME,
                identity,
                date=now,
                since=since,
                source=source,
                evidence_url=unused[0][0].url,
                reason=(
                    f"{identity.name} has admin rights on {listed} but has not used them "
                    f"since {fmt_date(since)}. Unused admin rights add risk for no benefit."
                ),
                action=make_action(
                    revoke_privilege_kind(source),
                    source,
                    identity,
                    f"Remove admin rights on {listed}.",
                    drops_privilege=resources,
                ),
            )
        )
    return findings
