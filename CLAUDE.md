# Onboarding Radar

Detects risky access and activity by new hires in their first 30 days,
explains every score, and proposes fixes that a human must approve.

## Scope of v1
- GitHub only (REST API). Okta/AWS come later behind the same Source interface.
- Must run fully offline: `python -m radar demo` uses synthetic data.
- Demo org: 12 new hires, 3 teams, 3 risky storylines; dates relative to today.
- `radar demo --export site/` builds a static, read-only dashboard for GitHub Pages.
- A test runs the demo and checks each storyline reaches its expected level.

## Architecture
- radar/sources/   one module per source; each returns normalized Event and Identity objects
- radar/signals/   one function per signal: (identity, events, peers) -> list[Finding]
- radar/scoring.py severity points, levels, always-urgent rules, "what lowers the score"
- radar/peers.py   team baselines (median admin repo count per team)
- radar/scenarios/ labeled synthetic orgs + an evaluator that reports detection rate and false positives
- radar/server.py  FastAPI dashboard + approve endpoint
- tests/           pytest, mirrors the package layout

## Rules
- Every Finding has: signal name, date, source, evidence URL, plain-English reason.
- Scoring is pure functions with no I/O, fully unit-tested.
- Weights live in one config file, never hardcoded in signal code.
- Server binds to 127.0.0.1 only. Every POST needs a per-run random token.
  No wildcard CORS. Re-validate targets server-side before any action.
- Actions default to --dry-run. Log every approval to an audit file.
- Secrets only from .env; never print them.
- Small, focused commits. Run `pytest` before every commit.

## How to work with me
- Explain each new file in a few sentences after writing it.
- Before changing scoring or weights, show the scenario evaluation before and after.
- Ask before adding a dependency.
