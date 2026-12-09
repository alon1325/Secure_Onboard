"""Turn findings into a score, a level, and the smallest fix list back to OK.

Pure functions only: no I/O, no clock. Callers pass `now`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable

from radar import config
from radar.models import Finding, Level


def points(finding: Finding) -> int:
    return config.SEVERITY_POINTS[finding.severity]


def is_always_urgent(finding: Finding) -> bool:
    return finding.signal in config.ALWAYS_URGENT_SIGNALS


def in_window(finding: Finding, now: datetime) -> bool:
    """True if the finding is dated within the last SCORE_WINDOW_DAYS (inclusive)."""
    start = now - timedelta(days=config.SCORE_WINDOW_DAYS)
    return start <= finding.date <= now


def counted(findings: Iterable[Finding], now: datetime) -> list[Finding]:
    return [f for f in findings if in_window(f, now)]


def level_for_points(total: int) -> Level:
    if total >= config.URGENT_MIN_POINTS:
        return Level.URGENT
    if total >= config.REVIEW_MIN_POINTS:
        return Level.REVIEW
    return Level.OK


def level_for(findings: Iterable[Finding]) -> Level:
    """Level of an already-windowed list of findings."""
    findings = list(findings)
    if any(is_always_urgent(f) for f in findings):
        return Level.URGENT
    return level_for_points(sum(points(f) for f in findings))


def fixes_to_ok(findings: Iterable[Finding]) -> list[Finding]:
    """Smallest set of findings whose resolution brings the level back to OK.

    Every always-urgent finding must go (nothing else can clear it). After that,
    removing the heaviest remaining findings first reaches the OK threshold with
    the fewest removals. Ties break by date, newest first, for a stable order.
    """
    findings = list(findings)
    must = [f for f in findings if is_always_urgent(f)]
    rest = sorted(
        (f for f in findings if not is_always_urgent(f)),
        key=lambda f: (-points(f), -f.date.timestamp(), f.signal),
    )
    remaining = sum(points(f) for f in rest)
    chosen = list(must)
    for f in rest:
        if level_for_points(remaining) is Level.OK:
            break
        chosen.append(f)
        remaining -= points(f)
    return chosen


@dataclass(frozen=True)
class ScoreCard:
    identity_id: str
    points: int
    level: Level
    findings: tuple[Finding, ...]  # only in-window findings
    fixes: tuple[Finding, ...]  # smallest set to resolve to reach OK

    @property
    def points_after_fixes(self) -> int:
        return self.points - sum(points(f) for f in self.fixes)


def score_identity(identity_id: str, findings: Iterable[Finding], now: datetime) -> ScoreCard:
    window = [f for f in counted(findings, now) if f.identity_id == identity_id]
    window.sort(key=lambda f: f.date)
    return ScoreCard(
        identity_id=identity_id,
        points=sum(points(f) for f in window),
        level=level_for(window),
        findings=tuple(window),
        fixes=tuple(fixes_to_ok(window)),
    )
