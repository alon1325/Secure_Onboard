"""Normalized data model shared by sources, signals and scoring.

Nothing here is specific to one source. A source (GitHub, AWS, a firewall...)
translates its raw data into these types:

  Identity  a person, with their account id in each source
  Grant     access a person holds on one resource (repo, AWS account, firewall...)
  Event     something a person did, in one source, on one resource

Event kinds and action kinds are plain strings owned by each source
(e.g. "github.push"), so adding a source never touches this file.
All datetimes are timezone-aware UTC.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Level(str, Enum):
    OK = "ok"
    REVIEW = "review"
    URGENT = "urgent"


@dataclass(frozen=True)
class Grant:
    """Access an identity currently holds on one resource.

    `privileged` marks admin-level access in that source's terms (GitHub repo
    admin, AWS AdministratorAccess, firewall admin...). Cross-source signals
    such as early_admin look only at this flag, never at `role`.
    """

    source: str
    resource: str
    role: str
    privileged: bool
    granted_at: datetime
    resource_type: str = "resource"  # singular noun for wording: "repository", "AWS account"
    url: str = ""


@dataclass(frozen=True)
class Identity:
    """A person. `id` is the canonical id; `accounts` maps source -> account id."""

    id: str
    name: str
    team: str
    joined_at: datetime
    accounts: Mapping[str, str] = field(default_factory=dict)
    grants: tuple[Grant, ...] = ()

    def privileged_grants(self, source: str | None = None) -> list[Grant]:
        return [
            g for g in self.grants if g.privileged and (source is None or g.source == source)
        ]

    def grant_sources(self) -> list[str]:
        return sorted({g.source for g in self.grants})


@dataclass(frozen=True)
class Event:
    """Something an identity did. `actor_id` is the canonical Identity.id."""

    id: str
    actor_id: str
    kind: str  # namespaced by source, e.g. "github.push"
    timestamp: datetime
    source: str
    resource: str
    url: str
    details: Mapping[str, Any] = field(default_factory=dict)


def revoke_privilege_kind(source: str) -> str:
    """The one action kind every source with privileged grants must execute:
    lower the listed privileged grants to the source's normal level."""
    return f"{source}.revoke_privilege"


@dataclass(frozen=True)
class Action:
    """A concrete remediation a human can approve.

    The effect is structured and source-neutral so the engine can simulate it
    (what would the score be after?) and an executor can carry it out:
      drops_privilege  resources whose privileged grant would be lowered
      event_ids        events whose findings this action resolves
      resources        every resource the action touches (for display and
                       server-side re-validation before execution)
      subject          e.g. the outside account to remove
    `kind` is namespaced by source ("github.remove_collaborator"), and is what
    an executor dispatches on.
    """

    kind: str
    source: str
    identity_id: str
    description: str
    resources: tuple[str, ...] = ()
    drops_privilege: tuple[str, ...] = ()
    event_ids: tuple[str, ...] = ()
    subject: str = ""

    @property
    def effect(self) -> tuple:
        """Two actions with the same effect are the same fix, whatever the wording."""
        return (
            self.kind,
            self.source,
            self.identity_id,
            tuple(sorted(self.resources)),
            tuple(sorted(self.drops_privilege)),
            tuple(sorted(self.event_ids)),
            self.subject,
        )


@dataclass(frozen=True)
class Finding:
    """One piece of evidence that raised an identity's risk.

    `reason` is plain English for a non-security reader; `action` is the fix a
    human could approve to resolve it.

    `date` is what scoring windows on. For a one-off event it is when the event
    happened. For an ongoing condition (e.g. unused admin) it is when the
    condition was observed, and `since` says when the condition began.
    """

    signal: str
    identity_id: str
    severity: Severity
    date: datetime
    source: str
    evidence_url: str
    reason: str
    action: Action
    since: datetime | None = None

    @property
    def fix(self) -> str:
        return self.action.description
