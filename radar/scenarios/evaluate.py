"""Scenario evaluation: how well does the engine match the labels?

Run before and after any change to scoring, weights or thresholds
(CLAUDE.md), and compare. Pure: callers pass `now`.

Metrics
  detection        storyline people the engine flags (level above OK)
  false positives  non-storyline people the engine flags
  level matches    people whose level equals the label exactly
  fixes            total fix steps proposed for flagged people (fewer is better
                   when the outcome is the same)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Iterable

from radar.engine import analyze
from radar.models import Level
from radar.scenarios.base import Scenario


@dataclass(frozen=True)
class PersonResult:
    scenario: str
    identity_id: str
    name: str
    storyline: str | None
    expected: Level
    actual: Level
    points: int
    fixes: int
    points_after_fixes: int

    @property
    def flagged(self) -> bool:
        return self.actual is not Level.OK

    @property
    def matches(self) -> bool:
        return self.actual is self.expected


@dataclass(frozen=True)
class EvalReport:
    results: tuple[PersonResult, ...]

    @property
    def storylines(self) -> list[PersonResult]:
        return [r for r in self.results if r.storyline]

    @property
    def detected(self) -> list[PersonResult]:
        return [r for r in self.storylines if r.flagged]

    @property
    def false_positives(self) -> list[PersonResult]:
        return [r for r in self.results if not r.storyline and r.flagged]

    @property
    def mismatches(self) -> list[PersonResult]:
        return [r for r in self.results if not r.matches]

    @property
    def total_fixes(self) -> int:
        return sum(r.fixes for r in self.results)


def evaluate(scenarios: Iterable[Scenario], now: datetime) -> EvalReport:
    results = []
    for scenario in scenarios:
        cards = {c.identity_id: c for c in analyze(scenario.identities, scenario.events, now=now)}
        for person in scenario.people:
            card = cards[person.identity.id]
            results.append(
                PersonResult(
                    scenario=scenario.name,
                    identity_id=person.identity.id,
                    name=person.identity.name,
                    storyline=person.storyline,
                    expected=person.expected,
                    actual=card.level,
                    points=card.points,
                    fixes=len(card.fixes),
                    points_after_fixes=card.points_after_fixes,
                )
            )
    return EvalReport(tuple(results))


def render_report(report: EvalReport) -> str:
    n_story = len(report.storylines)
    n_clean = len(report.results) - n_story
    lines = [
        f"Detection        {len(report.detected)}/{n_story} storylines flagged",
        f"False positives  {len(report.false_positives)}/{n_clean} non-storyline people flagged",
        f"Level matches    {len(report.results) - len(report.mismatches)}/{len(report.results)}",
        f"Fix steps        {report.total_fixes} in total",
        "",
    ]
    header = [
        "Scenario", "Name", "Storyline", "Expected", "Actual", "Score", "Fixes", "After", "Result"
    ]
    rows = [header]
    for r in report.results:
        if r.matches:
            verdict = "ok"
        elif r.storyline and not r.flagged:
            verdict = "MISSED"
        elif not r.storyline and r.flagged:
            verdict = "FALSE POSITIVE"
        else:
            verdict = "WRONG LEVEL"
        rows.append(
            [
                r.scenario,
                r.name,
                r.storyline or "-",
                r.expected.value,
                r.actual.value,
                str(r.points),
                str(r.fixes) if r.fixes else "-",
                str(r.points_after_fixes) if r.fixes else "-",
                verdict,
            ]
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(header))]
    for i, row in enumerate(rows):
        lines.append("  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip())
        if i == 0:
            lines.append("  ".join("-" * w for w in widths))
    return "\n".join(lines)
