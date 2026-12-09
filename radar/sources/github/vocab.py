"""GitHub vocabulary: the event and action kinds this source emits."""

from __future__ import annotations

from enum import StrEnum

SOURCE = "github"
RESOURCE_TYPE = "repository"
PRIVILEGED_ROLES = frozenset({"admin"})


class GitHubEvent(StrEnum):
    SECRET_SCANNING_ALERT = "github.secret_scanning_alert"  # details: secret_type, resolution
    REPO_VISIBILITY_CHANGED = "github.repo_visibility_changed"  # details: from, to
    COLLABORATOR_ADDED = "github.collaborator_added"  # details: invitee, external, permission
    PUSH = "github.push"  # details: files (changed paths), sha
    PULL_REQUEST_MERGED = "github.pull_request_merged"  # details: number, approvals


class GitHubAction(StrEnum):
    ROTATE_SECRET = "github.rotate_secret"  # manual: a human rotates the key
    MAKE_PRIVATE = "github.make_private"
    REMOVE_COLLABORATOR = "github.remove_collaborator"
    REVIEW_CHANGE = "github.review_change"  # manual
    REVOKE_PRIVILEGE = "github.revoke_privilege"  # admin -> write (see revoke_privilege_kind)


def is_privileged(role: str) -> bool:
    return role in PRIVILEGED_ROLES
