"""Turn findings into a score, a level, and the smallest set of fixes back to OK.

Pure functions only: no I/O, no clock. Callers pass `now`.

"What lowers the score" works on actions, not findings: one action can clear
several findings (downgrading admin can clear early_admin, unused_admin and
access_above_peers at once). The caller supplies an `outcome` function that
says which findings would remain after a set of actions; the engine does this
by re-running the signals on the changed state. Without one, each action
clears exactly the findings that proposed it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import combinations
from typing import Callable, Iterable, Sequence

from radar import config
from radar.models import Action, Finding, Level

Outcome = Callable[[Sequence[Action]], list[Finding]]


def points(finding: Finding) -> int:
    return config.SEVERITY_POINTS[finding.severity]


def total_points(findings: Iterable[Finding]) -> int:
    return sum(points(f) for f in findings)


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
    return level_for_points(total_points(findings))


def candidate_actions(findings: Iterable[Finding]) -> list[Action]:
    """The distinct actions the findings propose, deduplicated by effect."""
    seen: dict[tuple, Action] = {}
    for f in sorted(findings, key=lambda f: (-points(f), f.date, f.signal)):
        seen.setdefault(f.action.effect, f.action)
    return list(seen.values())


def independent_outcome(findings: Sequence[Finding]) -> Outcome:
    """Each action clears exactly the findings that proposed it."""

    def outcome(actions: Sequence[Action]) -> list[Finding]:
        done = {a.effect for a in actions}
        return [f for f in findings if f.action.effect not in done]

    return outcome


def _blast(actions: Sequence[Action]) -> int:
    """How disruptive a plan is: resources touched plus actions taken."""
    return sum(len(a.resources) for a in actions) + len(actions)


def plan_fixes(
    findings: Sequence[Finding], outcome: Outcome | None = None
) -> tuple[tuple[Action, ...], list[Finding]]:
    """Fewest actions whose outcome is level OK; returns (actions, remaining findings).

    Among plans of the same size, prefer the lowest remaining score, then the
    least disruptive. Exhaustive up to FIX_SEARCH_MAX_ACTIONS candidates,
    greedy beyond that. If no plan reaches OK, returns every candidate.
    """
    outcome = outcome or independent_outcome(findings)
    if level_for(findings) is Level.OK:
        return (), list(findings)
    candidates = candidate_actions(findings)

    if len(candidates) <= config.FIX_SEARCH_MAX_ACTIONS:
        for size in range(1, len(candidates) + 1):
            best: tuple[tuple, tuple[Action, ...], list[Finding]] | None = None
            for plan in combinations(candidates, size):
                remaining = outcome(plan)
                if level_for(remaining) is not Level.OK:
                    continue
                rank = (total_points(remaining), _blast(plan))
                if best is None or rank < best[0]:
                    best = (rank, plan, remaining)
            if best:
                return best[1], best[2]
    else:
        plan: list[Action] = []
        remaining = list(findings)
        pool = list(candidates)
        while pool and level_for(remaining) is not Level.OK:
            step = min(
                pool,
                key=lambda a: (
                    any(is_always_urgent(f) for f in outcome([*plan, a])),
                    total_points(outcome([*plan, a])),
                ),
            )
            plan.append(step)
            pool.remove(step)
            remaining = outcome(plan)
        if level_for(remaining) is Level.OK:
            return tuple(plan), remaining

    return tuple(candidates), outcome(candidates)


@dataclass(frozen=True)
class ScoreCard:
    identity_id: str
    points: int
    level: Level
    findings: tuple[Finding, ...]  # only in-window findings
    fixes: tuple[Action, ...]  # fewest actions that bring the level to OK
    points_after_fixes: int


def score_identity(
    identity_id: str,
    findings: Iterable[Finding],
    now: datetime,
    outcome: Outcome | None = None,
) -> ScoreCard:
    window = [f for f in counted(findings, now) if f.identity_id == identity_id]
    window.sort(key=lambda f: f.date)
    fixes, remaining = plan_fixes(window, outcome)
    return ScoreCard(
        identity_id=identity_id,
        points=total_points(window),
        level=level_for(window),
        findings=tuple(window),
        fixes=fixes,
        points_after_fixes=total_points(remaining),
    )
