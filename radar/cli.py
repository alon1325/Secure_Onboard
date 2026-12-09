"""Command line entry point. The only place that reads the clock or prints."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from radar.engine import analyze
from radar.scenarios import SCENARIOS
from radar.scenarios.base import Scenario
from radar.scenarios.demo_org import build_demo_org
from radar.scenarios.evaluate import evaluate, render_report
from radar.scoring import ScoreCard

_LEVEL_ORDER = {"urgent": 0, "review": 1, "ok": 2}


def render_score_table(org: Scenario,cards: Sequence[ScoreCard], now: datetime) -> str:
    by_id = {c.identity_id: c for c in cards}
    people = sorted(
        (p.identity for p in org.people),
        key=lambda i: (_LEVEL_ORDER[by_id[i.id].level.value], -by_id[i.id].points, i.name),
    )

    header = ["Name", "Team", "Days in", "Score", "Level", "Signals (last 30 days)"]
    table = [header]
    for ident in people:
        card = by_id[ident.id]
        table.append(
            [
                ident.name,
                ident.team,
                str((now - ident.joined_at).days),
                str(card.points),
                card.level.value.upper(),
                ", ".join(sorted({f.signal for f in card.findings})) or "-",
            ]
        )
    widths = [max(len(row[i]) for row in table) for i in range(len(header))]

    def fmt(row: list[str]) -> str:
        return "  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip()

    lines = [fmt(header), fmt(["-" * w for w in widths])]
    lines += [fmt(row) for row in table[1:]]

    flagged = [i for i in people if by_id[i.id].fixes]
    if flagged:
        lines += ["", "What would bring them back to OK:"]
        for ident in flagged:
            card = by_id[ident.id]
            lines.append(f"  {ident.name} ({card.points} -> {card.points_after_fixes})")
            for action in card.fixes:
                lines.append(f"    - {action.description}")
    return "\n".join(lines)


def cmd_score_demo(args: argparse.Namespace) -> int:
    now = datetime.now(timezone.utc)
    org = build_demo_org(now)
    cards = analyze(org.identities, org.events, now=now)
    print(render_score_table(org, cards, now))
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    now = datetime.now(timezone.utc)
    names = args.scenario or list(SCENARIOS)
    report = evaluate([SCENARIOS[n](now) for n in names], now)
    print(render_report(report))
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    from radar.credentials import MissingSecret
    from radar.roster import RosterError
    from radar.scan import render_scan, scan_github
    from radar.sources.github.client import GitHubError

    now = datetime.now(timezone.utc)
    try:
        result = scan_github(args.org, Path(args.roster), now)
    except (MissingSecret, RosterError, GitHubError, ValueError, OSError) as e:
        print(f"scan failed: {e}", file=sys.stderr)
        return 2
    print(render_scan(result, now))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m radar")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("score-demo", help="score the synthetic demo org and print a table")
    p.set_defaults(func=cmd_score_demo)
    p = sub.add_parser("evaluate", help="compare engine levels with scenario labels")
    p.add_argument(
        "--scenario", action="append", choices=sorted(SCENARIOS),
        help="scenario to evaluate (repeatable; default: all)",
    )
    p.set_defaults(func=cmd_evaluate)
    p = sub.add_parser("scan", help="score new hires in a real GitHub org (token: GITHUB_TOKEN)")
    p.add_argument("--org", required=True, help="GitHub organization login")
    p.add_argument("--roster", required=True, help="CSV of new hires (see examples/roster.example.csv)")
    p.set_defaults(func=cmd_scan)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
