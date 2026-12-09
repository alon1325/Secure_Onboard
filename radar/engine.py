"""Glue: run every signal for every identity, then score.

Sources produce (identities, events); this turns them into score cards.
Still pure: no I/O and no clock, `now` is passed in.
"""

from __future__ import annotations

from datetime import datetime
from typing import Iterable

from radar.models import Event, Identity
from radar.peers import team_peers
from radar.scoring import ScoreCard, score_identity
from radar.signals import run_all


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
        findings = run_all(identity, events, peers, now=now)
        cards.append(score_identity(identity.id, findings, now))
    return cards
