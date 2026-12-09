"""Sources: one package per system we read from (GitHub today; AWS, Okta later).

A source turns its raw data into normalized Identity / Grant / Event objects.
It never scores and never decides what is risky; that is the signals' job.

Contract for a new source `radar/sources/<name>/`:
  vocab.py   SOURCE name, the event kinds and action kinds it emits (StrEnum,
             values prefixed "<name>."), and which roles count as privileged
  client.py  the only module that does I/O for this source (HTTP, SDK...)
  normalize.py  pure functions: raw API payloads -> Events / Grants
  __init__.py   a class implementing `Source` below

People are matched across sources through the roster (radar/roster.py):
every Event.actor_id and every Grant holder is the canonical Identity.id.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from typing import Mapping, Protocol, Sequence

from radar.models import Event, Grant, Identity


@dataclass(frozen=True)
class SourceData:
    """What one source knows: grants per identity id, events, and what it could
    not read (e.g. a feature not enabled), so gaps are reported, never hidden."""

    grants: Mapping[str, tuple[Grant, ...]]
    events: tuple[Event, ...]
    warnings: tuple[str, ...] = ()


class Source(Protocol):
    name: str

    def collect(self, people: Sequence[Identity], *, since: datetime, now: datetime) -> SourceData:
        """Fetch grants and events for these people, from `since` up to `now`."""
        ...


def merge_into(
    people: Sequence[Identity], data: Sequence[SourceData]
) -> tuple[list[Identity], list[Event]]:
    """Attach every source's grants to the people; concatenate all events."""
    out = [
        replace(p, grants=p.grants + tuple(g for d in data for g in d.grants.get(p.id, ())))
        for p in people
    ]
    events = sorted((e for d in data for e in d.events), key=lambda e: e.timestamp)
    return out, events
