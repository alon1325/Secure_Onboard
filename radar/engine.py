"""Glue: run every signal for every identity, score, and plan fixes.

Sources produce (identities, events); this turns them into score cards.
Still pure: no I/O and no clock, `now` is passed in.

Fix planning simulates actions instead of assuming findings are independent:
apply the actions to a copy of the identity, re-run the signals, and drop
findings whose triggering events the actions resolve.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Iterable, Sequence

from radar.models import Action, Event, Finding, Identity
from radar.peers import team_peers
from radar.scoring import ScoreCard, counted, score_identity
from radar.signals import run_all


def apply_actions(identity: Identity, actions: Sequence[Action]) -> Identity:
    """The identity as it would be after the actions. Source-neutral: any action
    listing a resource in `drops_privilege` lowers that grant in its source."""
    drop = {
        (a.source, resource)
        for a in actions
        if a.identity_id == identity.id
        for resource in a.drops_privilege
    }
    if not drop:
        return identity
    grants = tuple(
        replace(g, privileged=False) if g.privileged and (g.source, g.resource) in drop else g
        for g in identity.grants
    )
    return replace(identity, grants=grants)


def resolved_by(finding: Finding, resolved_events: set[str]) -> bool:
    ids = finding.action.event_ids
    return bool(ids) and set(ids) <= resolved_events


def analyze(
    identities: Iterable[Identity],
    events: Iterable[Event],
    *,
    now: datetime,
) -> list[ScoreCard]:
    identities = list(identities)
    events = list(events)
    cards = []
    for identity in identities:
        peers = team_peers(identity, identities)

        def outcome(actions: Sequence[Action], identity=identity, peers=peers) -> list[Finding]:
            resolved = {eid for a in actions for eid in a.event_ids}
            changed = apply_actions(identity, actions)
            after = run_all(changed, events, peers, now=now)
            return [f for f in counted(after, now) if not resolved_by(f, resolved)]

        findings = run_all(identity, events, peers, now=now)
        cards.append(score_identity(identity.id, findings, now, outcome=outcome))
    return cards
