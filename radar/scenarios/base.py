"""Building blocks for labeled synthetic orgs.

A Scenario is a set of people and events where every person carries the level
we expect the engine to assign. Dates are offsets from `now`, so a scenario
behaves the same whichever day it runs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import count
from typing import Any

from radar.models import ADMIN_ROLE, Event, EventKind, Grant, Identity, Level


@dataclass(frozen=True)
class LabeledPerson:
    identity: Identity
    expected: Level
    storyline: str | None = None  # set when this person is a risk we must catch
    note: str = ""


@dataclass(frozen=True)
class Scenario:
    name: str
    people: tuple[LabeledPerson, ...]
    events: tuple[Event, ...]

    @property
    def identities(self) -> list[Identity]:
        return [p.identity for p in self.people]

    def person(self, identity_id: str) -> LabeledPerson:
        return next(p for p in self.people if p.identity.id == identity_id)

    def storyline(self, name: str) -> LabeledPerson:
        return next(p for p in self.people if p.storyline == name)


@dataclass
class ScenarioBuilder:
    name: str
    org: str
    now: datetime
    people: list[LabeledPerson] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    _ids: Any = field(default_factory=lambda: count(1))

    def ago(self, days: float) -> datetime:
        return self.now - timedelta(days=days)

    def person(
        self,
        login: str,
        name: str,
        team: str,
        joined_days_ago: float,
        expected: Level,
        *,
        admin: dict[str, float] | None = None,
        storyline: str | None = None,
        note: str = "",
    ) -> str:
        """admin maps repo -> days ago the admin grant was made."""
        grants = tuple(
            Grant(
                repo=f"{self.org}/{repo}",
                role=ADMIN_ROLE,
                granted_at=self.ago(age),
                url=f"https://github.com/{self.org}/{repo}/settings/access?query={login}",
            )
            for repo, age in (admin or {}).items()
        )
        identity = Identity(
            id=login,
            name=name,
            team=team,
            joined_at=self.ago(joined_days_ago),
            grants=grants,
        )
        self.people.append(LabeledPerson(identity, expected, storyline, note))
        return login

    def event(self, actor: str, kind: EventKind, days_ago: float, repo: str, **details) -> None:
        n = next(self._ids)
        full_repo = f"{self.org}/{repo}"
        paths = {
            EventKind.SECRET_SCANNING_ALERT: f"security/secret-scanning/{n}",
            EventKind.REPO_VISIBILITY_CHANGED: "settings",
            EventKind.COLLABORATOR_INVITED: "settings/access",
            EventKind.PUSH: f"commit/{n:07x}",
            EventKind.PULL_REQUEST_MERGED: f"pull/{details.get('number', n)}",
        }
        self.events.append(
            Event(
                id=f"{self.name}-evt-{n}",
                actor_id=actor,
                kind=kind,
                timestamp=self.ago(days_ago),
                source="github",
                repo=full_repo,
                url=f"https://github.com/{full_repo}/{paths[kind]}",
                details=details,
            )
        )

    def push(self, actor: str, days_ago: float, repo: str, *files: str) -> None:
        self.event(actor, EventKind.PUSH, days_ago, repo, files=list(files or ["src/main.py"]))

    def merge(self, actor: str, days_ago: float, repo: str, number: int, approvals: int) -> None:
        self.event(
            actor, EventKind.PULL_REQUEST_MERGED, days_ago, repo, number=number, approvals=approvals
        )

    def build(self) -> Scenario:
        return Scenario(name=self.name, people=tuple(self.people), events=tuple(self.events))
