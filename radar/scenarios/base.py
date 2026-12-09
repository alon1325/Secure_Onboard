"""Building blocks for labeled synthetic orgs.

A Scenario is a set of people and events where every person carries the level
we expect the engine to assign. Dates are offsets from `now`, so a scenario
behaves the same whichever day it runs.

The builder has GitHub shortcuts (admin=, event, push, merge) and generic
grant / source_event methods for any other source, so a scenario for a new
source needs no changes here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import count
from typing import Any

from radar.models import Event, Grant, Identity, Level
from radar.sources.github import vocab as gh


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
class _Pending:
    identity: Identity
    expected: Level
    storyline: str | None
    note: str
    grants: list[Grant] = field(default_factory=list)


@dataclass
class ScenarioBuilder:
    name: str
    org: str  # GitHub org used by the GitHub shortcuts
    now: datetime
    _people: dict[str, _Pending] = field(default_factory=dict)
    events: list[Event] = field(default_factory=list)
    _ids: Any = field(default_factory=lambda: count(1))

    def ago(self, days: float) -> datetime:
        return self.now - timedelta(days=days)

    # --- people and grants ------------------------------------------------------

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
        """Add a person whose canonical id is their GitHub login.
        admin maps repo -> days ago a GitHub admin grant was made."""
        identity = Identity(
            id=login,
            name=name,
            team=team,
            joined_at=self.ago(joined_days_ago),
            accounts={gh.SOURCE: login},
        )
        self._people[login] = _Pending(identity, expected, storyline, note)
        for repo, age in (admin or {}).items():
            self.grant(
                login,
                gh.SOURCE,
                f"{self.org}/{repo}",
                role="admin",
                privileged=True,
                days_ago=age,
                resource_type=gh.RESOURCE_TYPE,
                url=f"https://github.com/{self.org}/{repo}/settings/access?query={login}",
            )
        return login

    def grant(
        self,
        person: str,
        source: str,
        resource: str,
        *,
        role: str,
        privileged: bool,
        days_ago: float,
        resource_type: str = "resource",
        url: str = "",
    ) -> None:
        self._people[person].grants.append(
            Grant(
                source=source,
                resource=resource,
                role=role,
                privileged=privileged,
                granted_at=self.ago(days_ago),
                resource_type=resource_type,
                url=url,
            )
        )

    # --- events -----------------------------------------------------------------

    def source_event(
        self,
        actor: str,
        source: str,
        kind: str,
        days_ago: float,
        resource: str,
        url: str,
        **details,
    ) -> None:
        n = next(self._ids)
        self.events.append(
            Event(
                id=f"{self.name}-evt-{n}",
                actor_id=actor,
                kind=kind,
                timestamp=self.ago(days_ago),
                source=source,
                resource=resource,
                url=url.format(n=n),
                details=details,
            )
        )

    def event(self, actor: str, kind: gh.GitHubEvent, days_ago: float, repo: str, **details) -> None:
        full = f"{self.org}/{repo}"
        path = {
            gh.GitHubEvent.SECRET_SCANNING_ALERT: "security/secret-scanning/{n}",
            gh.GitHubEvent.REPO_VISIBILITY_CHANGED: "settings",
            gh.GitHubEvent.COLLABORATOR_ADDED: "settings/access",
            gh.GitHubEvent.PUSH: "commit/{n:07x}",
            gh.GitHubEvent.PULL_REQUEST_MERGED: f"pull/{details.get('number', '{n}')}",
        }[kind]
        self.source_event(actor, gh.SOURCE, kind, days_ago, full, f"https://github.com/{full}/{path}", **details)

    def push(self, actor: str, days_ago: float, repo: str, *files: str) -> None:
        self.event(actor, gh.GitHubEvent.PUSH, days_ago, repo, files=list(files or ["src/main.py"]))

    def merge(self, actor: str, days_ago: float, repo: str, number: int, approvals: int) -> None:
        self.event(
            actor, gh.GitHubEvent.PULL_REQUEST_MERGED, days_ago, repo,
            number=number, approvals=approvals,
        )

    def build(self) -> Scenario:
        people = tuple(
            LabeledPerson(
                identity=Identity(
                    id=p.identity.id,
                    name=p.identity.name,
                    team=p.identity.team,
                    joined_at=p.identity.joined_at,
                    accounts=p.identity.accounts,
                    grants=tuple(p.grants),
                ),
                expected=p.expected,
                storyline=p.storyline,
                note=p.note,
            )
            for p in self._people.values()
        )
        return Scenario(name=self.name, people=people, events=tuple(self.events))
