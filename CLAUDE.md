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
                   (fewest Actions that reach OK, given an outcome function)
- radar/engine.py  runs signals per identity, scores, and simulates Actions
                   (re-runs signals on the changed state) to plan fixes
- radar/peers.py   team baselines (median admin repo count per team)
- radar/scenarios/ labeled synthetic orgs + an evaluator that reports detection rate and false positives
                   (`python -m radar evaluate`; add an edge-case person for each tuning decision)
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

## Protecting user data
Radar handles data about real employees (names, logins, activity, risk scores)
and about leaked secrets. Treat all of it as sensitive. These rules apply to
every change; if a task seems to need breaking one, stop and ask.

Collect less
- Fetch only the fields a signal needs. No commit contents, diffs, emails or
  personal details beyond login, display name and team.
- Never store, print, log or put in a Finding the value of a leaked secret:
  only its type, repo, commit and alert URL.

Keep real data off the internet
- The static export (`--export`, GitHub Pages) is public. It may only be built
  from `radar/scenarios/` synthetic data; refuse to export data from a live source.
- Never commit real org data, exports, audit logs or `.env`; keep them in
  .gitignore. Tests and fixtures use synthetic names only.

Credentials
- Tokens come only from `.env`/environment, never from args, code or config.
  Never echo them, including in exceptions, logs and `repr()` of objects.
- Read-only, least-privilege token for detection; any write action uses a
  separate token and goes through the approve flow.

Treat source data as untrusted
- Names, repo names, PR titles and other API data may be hostile: escape them
  in all HTML output (no `|safe`, no innerHTML), and send a strict
  Content-Security-Policy from the server.
- Validate identifiers (login, repo) against an allowlist pattern before using
  them in a URL, path, command or action.

Server and actions (in addition to the rules above)
- Compare tokens with `secrets.compare_digest`. Reject requests with an
  unexpected Host or Origin header.
- The audit log records who approved what and when; it never holds tokens
  or secret values.

Scores are about access, not about people
- A score is a prompt to look, not a verdict. Wording in reasons and UI stays
  neutral and factual; no blame, no guesses about intent.
- Only show a person's findings to people who need them; never send scores
  to third-party services.

Verify it
- Keep a test that runs the demo and the CLI and fails if output contains
  anything that looks like a credential (e.g. `AKIA[0-9A-Z]{16}`, `ghp_`).
- Run /security-review before merging changes to sources, the server or actions.

## How to work with me
- Explain each new file in a few sentences after writing it.
- Before changing scoring or weights, show the scenario evaluation before and after.
- Ask before adding a dependency.
