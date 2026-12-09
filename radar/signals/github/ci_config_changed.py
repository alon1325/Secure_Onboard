"""ci_config_changed: this person pushed a change to CI/CD pipeline files."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Sequence

from radar import config
from radar.models import Event, Finding, Identity
from radar.signals._common import event_action, make_finding, own_events, short_name
from radar.sources.github.vocab import GitHubAction, GitHubEvent

NAME = "ci_config_changed"


def is_ci_path(path: str) -> bool:
    path = path.removeprefix("./")
    name = path.rsplit("/", 1)[-1]
    for pattern in config.CI_CONFIG_PATTERNS:
        if pattern.endswith("/"):
            if path.startswith(pattern):
                return True
        elif path == pattern or name == pattern:
            return True
    return False


def detect(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    findings = []
    for e in own_events(identity, events, GitHubEvent.PUSH):
        ci_files = [p for p in e.details.get("files", []) if is_ci_path(p)]
        if not ci_files:
            continue
        files = ", ".join(ci_files)
        findings.append(
            make_finding(
                NAME,
                identity,
                date=e.timestamp,
                source=e.source,
                evidence_url=e.url,
                reason=(
                    f"{identity.name} changed the build pipeline of {short_name(e.resource)} "
                    f"({files}). Pipelines run with deploy credentials."
                ),
                action=event_action(
                    GitHubAction.REVIEW_CHANGE,
                    identity,
                    e,
                    f"Ask a pipeline owner to review the change to {files}.",
                ),
            )
        )
    return findings
