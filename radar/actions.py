"""Turning an approved Action into concrete steps, and running them.

Every Action gets a stable id from its effect, so an approval names exactly
one fix. Before anything runs, `plan_steps` re-derives every target from
trusted data (the roster and the action's own validated fields), never from
the request. Execution is dry-run unless the caller explicitly enables it.

Kinds a human must do by hand (rotate a secret, review a change) are never
executed; approving them only records the decision in the audit log.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Callable, Protocol

from radar.models import Action, Identity
from radar.sources.github.client import GitHubClient, name, repo_path
from radar.sources.github.vocab import SOURCE as GITHUB, GitHubAction


def action_id(action: Action) -> str:
    """Stable 16-hex id derived from the action's effect (not its wording)."""
    raw = json.dumps([str(x) if not isinstance(x, tuple) else list(x) for x in action.effect])
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Step:
    description: str
    method: str = ""  # empty for manual steps
    path: str = ""
    payload: dict | None = None

    @property
    def manual(self) -> bool:
        return not self.method


@dataclass
class Outcome:
    executed: bool
    steps: list[Step]
    errors: list[str] = field(default_factory=list)


class Executor(Protocol):
    def plan(self, action: Action, person: Identity) -> list[Step]: ...
    def run(self, steps: list[Step]) -> list[str]: ...


class UnsupportedAction(ValueError):
    pass


def github_steps(action: Action, person: Identity) -> list[Step]:
    """Concrete GitHub API steps for an action, with every target re-validated."""
    if action.source != GITHUB:
        raise UnsupportedAction(f"no executor for source {action.source!r}")
    login = person.accounts.get(GITHUB)
    if action.identity_id != person.id or not login:
        raise UnsupportedAction("action does not belong to this person")
    login = name(login)

    if action.kind == GitHubAction.REVOKE_PRIVILEGE:
        return [
            Step(
                f"Set {login}'s direct access on {repo} to write. If admin comes from a "
                "team, also remove them from that team.",
                "PUT",
                f"/repos/{repo_path(repo)}/collaborators/{login}",
                {"permission": "push"},
            )
            for repo in action.drops_privilege
        ]
    if action.kind == GitHubAction.REMOVE_COLLABORATOR:
        outsider = name(action.subject)
        return [
            Step(f"Remove {outsider} from {repo}.", "DELETE",
                 f"/repos/{repo_path(repo)}/collaborators/{outsider}")
            for repo in action.resources
        ]
    if action.kind == GitHubAction.MAKE_PRIVATE:
        return [
            Step(f"Make {repo} private.", "PATCH", f"/repos/{repo_path(repo)}", {"private": True})
            for repo in action.resources
        ]
    if action.kind in (GitHubAction.ROTATE_SECRET, GitHubAction.REVIEW_CHANGE):
        return [Step(f"Manual: {action.description}")]
    raise UnsupportedAction(f"unknown action kind {action.kind!r}")


class GitHubExecutor:
    """Runs GitHub steps with a *write* client, separate from the read-only one."""

    def __init__(self, client_factory: Callable[[], GitHubClient]) -> None:
        self._client_factory = client_factory

    def plan(self, action: Action, person: Identity) -> list[Step]:
        return github_steps(action, person)

    def run(self, steps: list[Step]) -> list[str]:
        client = self._client_factory()
        errors = []
        for step in steps:
            if step.manual:
                continue
            try:
                if step.method == "PUT":
                    client.put(step.path, step.payload)
                elif step.method == "PATCH":
                    client.patch(step.path, step.payload)
                elif step.method == "DELETE":
                    client.delete(step.path)
            except Exception as e:  # report per step, keep going
                errors.append(f"{step.method} {step.path}: {e}")
        return errors


def carry_out(executor: Executor, action: Action, person: Identity, *, dry_run: bool) -> Outcome:
    steps = executor.plan(action, person)
    if dry_run or all(s.manual for s in steps):
        return Outcome(executed=False, steps=steps)
    return Outcome(executed=True, steps=steps, errors=executor.run(steps))
