"""early_admin: privileged access granted within the first EARLY_ADMIN_DAYS after joining.

Works for any source with privileged grants. One finding per identity per
source, listing every early grant, so six early grants count once rather than
six times. Dated at the most recent early grant; `since` is the first one.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Iterable, Sequence

from radar import config
from radar.models import Event, Finding, Identity, revoke_privilege_kind
from radar.signals._common import grants_by_source, make_action, make_finding, resource_list

NAME = "early_admin"


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    cutoff = identity.joined_at + timedelta(days=config.EARLY_ADMIN_DAYS)
    findings = []
    for source, grants in grants_by_source(identity.privileged_grants()).items():
        early = sorted(
            (g for g in grants if g.granted_at < cutoff),
            key=lambda g: (g.granted_at, g.resource),
        )
        if not early:
            continue
        latest = early[-1]
        resources = [g.resource for g in early]
        listed = resource_list(resources, latest.resource_type)
        findings.append(
            make_finding(
                NAME,
                identity,
                date=latest.granted_at,
                since=early[0].granted_at,
                source=source,
                evidence_url=latest.url,
                reason=(
                    f"{identity.name} got admin rights on {listed} in their first "
                    f"{config.EARLY_ADMIN_DAYS} days. New hires rarely need admin that early."
                ),
                action=make_action(
                    revoke_privilege_kind(source),
                    source,
                    identity,
                    f"Remove admin rights on {listed} until they are justified.",
                    drops_privilege=resources,
                ),
            )
        )
    return findings
