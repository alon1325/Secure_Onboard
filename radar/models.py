"""Normalized data model shared by sources, signals and scoring.

Every source (GitHub today, Okta/AWS later) must translate its raw data into
these types, so signals and scoring never see source-specific shapes.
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


class EventKind(str, Enum):
    """Normalized activity types the signals understand."""

    SECRET_SCANNING_ALERT = "secret_scanning_alert"  # details: secret_type, resolution
    REPO_VISIBILITY_CHANGED = "repo_visibility_changed"  # details: from, to
    COLLABORATOR_INVITED = "collaborator_invited"  # details: invitee, external, permission
    PUSH = "push"  # details: files (list of changed paths)
    PULL_REQUEST_MERGED = "pull_request_merged"  # details: approvals, number


ADMIN_ROLE = "admin"


@dataclass(frozen=True)
class Grant:
    """A permission an identity currently holds on one repository."""

    repo: str
    role: str  # "read" | "write" | ADMIN_ROLE
    granted_at: datetime
    url: str = ""


@dataclass(frozen=True)
class Identity:
    id: str
    name: str
    team: str
    joined_at: datetime
    source: str = "github"
    grants: tuple[Grant, ...] = ()

    def admin_grants(self) -> list[Grant]:
        return [g for g in self.grants if g.role == ADMIN_ROLE]


@dataclass(frozen=True)
class Event:
    id: str
    actor_id: str
    kind: EventKind
    timestamp: datetime
    source: str
    repo: str
    url: str
    details: Mapping[str, Any] = field(default_factory=dict)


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


class ActionKind(str, Enum):
    ROTATE_SECRET = "rotate_secret"
    MAKE_PRIVATE = "make_private"
    REMOVE_COLLABORATOR = "remove_collaborator"
    REVIEW_CHANGE = "review_change"
    DOWNGRADE_ADMIN = "downgrade_admin"


@dataclass(frozen=True)
class Action:
    """A concrete remediation a human can approve.

    Its effect is structured so it can be simulated (what would the score be
    after?) and, later, executed:
      repos      DOWNGRADE_ADMIN: repos whose admin grant becomes write.
                 Other kinds: the repo the action touches.
      event_ids  events whose findings this action resolves.
      subject    e.g. the outside account to remove.
    """

    kind: ActionKind
    identity_id: str
    description: str
    repos: tuple[str, ...] = ()
    event_ids: tuple[str, ...] = ()
    subject: str = ""

    @property
    def effect(self) -> tuple:
        """Two actions with the same effect are the same fix, whatever the wording."""
        return (
            self.kind,
            self.identity_id,
            tuple(sorted(self.repos)),
            tuple(sorted(self.event_ids)),
            self.subject,
        )
