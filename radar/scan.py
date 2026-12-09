"""Scan a real GitHub org: roster + GitHub source -> score cards.

The token comes from GITHUB_TOKEN (environment or .env) and needs read-only
access: org members, repo metadata/contents/pull requests, and secret
scanning alerts if available. Detection never writes to GitHub.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Sequence

from radar import config
from radar.credentials import get_secret
from radar.engine import analyze
from radar.models import Event, Identity
from radar.roster import load_roster
from radar.scoring import ScoreCard
from radar.sources import merge_into
from radar.sources.github import GitHubSource
from radar.sources.github.client import GitHubClient
from radar.state import DEFAULT_DIR, load_first_seen, save_first_seen

TOKEN_VAR = "GITHUB_TOKEN"
_LEVEL_ORDER = {"urgent": 0, "review": 1, "ok": 2}


@dataclass(frozen=True)
class ScanResult:
    identities: tuple[Identity, ...]
    events: tuple[Event, ...]
    cards: tuple[ScoreCard, ...]
    warnings: tuple[str, ...]


def scan_github(
    org: str,
    roster: Path,
    now: datetime,
    *,
    state: Path = DEFAULT_DIR / "github-first-seen.json",
    client: GitHubClient | None = None,
) -> ScanResult:
    people = load_roster(roster)
    first_seen = load_first_seen(state)
    client = client or GitHubClient(get_secret(TOKEN_VAR))
    source = GitHubSource(org, client, first_seen)
    data = source.collect(people, since=now - timedelta(days=config.SCORE_WINDOW_DAYS), now=now)
    save_first_seen(state, first_seen)
    identities, events = merge_into(people, [data])
    cards = analyze(identities, events, now=now)
    return ScanResult(tuple(identities), tuple(events), tuple(cards), data.warnings)


def render_scan(result: ScanResult, now: datetime) -> str:
    by_id = {c.identity_id: c for c in result.cards}
    people = sorted(
        result.identities,
        key=lambda i: (_LEVEL_ORDER[by_id[i.id].level.value], -by_id[i.id].points, i.name),
    )
    rows: list[Sequence[str]] = [["Name", "Team", "Days in", "Score", "Level", "Signals (last 30 days)"]]
    for i in people:
        c = by_id[i.id]
        signals = ", ".join(sorted({f.signal for f in c.findings})) or "-"
        rows.append([i.name, i.team, str((now - i.joined_at).days), str(c.points), c.level.value.upper(), signals])
    widths = [max(len(r[k]) for r in rows) for k in range(len(rows[0]))]

    def fmt(r: Sequence[str]) -> str:
        return "  ".join(cell.ljust(w) for cell, w in zip(r, widths)).rstrip()

    lines = [fmt(rows[0]), fmt(["-" * w for w in widths]), *(fmt(r) for r in rows[1:])]
    flagged = [i for i in people if by_id[i.id].fixes]
    if flagged:
        lines += ["", "What would bring them back to OK (each needs human approval):"]
        for i in flagged:
            c = by_id[i.id]
            lines.append(f"  {i.name} ({c.points} -> {c.points_after_fixes})")
            lines += [f"    - {a.description}" for a in c.fixes]
    if result.warnings:
        lines += ["", "Could not read (results may be incomplete):"]
        lines += [f"  - {w}" for w in result.warnings]
    return "\n".join(lines)
