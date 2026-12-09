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
- radar/models.py  source-neutral types: Identity (with accounts per source), Grant
                   (resource + `privileged` flag), Event (namespaced `kind`), Action, Finding
- radar/sources/   one package per source (vocab, client, normalize); see the Source
                   protocol in radar/sources/__init__.py
- radar/signals/   one module per signal: (identity, events, peers, *, now) -> list[Finding],
                   discovered automatically. github/ = GitHub-specific events;
                   access/ = privileged-access signals that work for every source
- radar/scoring.py severity points, levels, always-urgent rules, "what lowers the score"
                   (fewest Actions that reach OK, given an outcome function)
- radar/engine.py  runs signals per identity, scores, and simulates Actions
                   (re-runs signals on the changed state) to plan fixes; no source-specific code
- radar/peers.py   team baselines (median privileged count per team, per source)
- radar/scenarios/ labeled synthetic orgs + an evaluator that reports detection rate and false positives
                   (`python -m radar evaluate`; add an edge-case person for each tuning decision)
- radar/roster.py  HR roster CSV: who is new, team, join date, account per source
- radar/credentials.py  `Secret` (unprintable) from environment/.env; the only token reader
- radar/actions.py approved Action -> concrete, re-validated steps; dry run by default
- radar/audit.py   append-only JSONL audit of approvals (.radar/audit.log)
- radar/server.py  FastAPI: live dashboard page + JSON API (read scores, approve fixes),
                   browser sign-in by one-time code -> HttpOnly cookie; `server` extra only
- radar/export.py  static page for GitHub Pages (synthetic only); `render_page` is the shared layout
- radar/live.py    the live page (same layout + approve/re-scan) and its static files
                   live.css / live.js; served only on 127.0.0.1, never exported
- tests/           pytest, mirrors the package layout; GitHub is faked, never called

## Running
- `python -m radar score-demo` / `evaluate`: offline, synthetic.
- `python -m radar scan --org ORG --roster roster.csv`: needs GITHUB_TOKEN (read-only).
- `python -m radar serve [--scenario demo | --org ORG --roster FILE] [--allow-origin URL]`:
  dashboard and API on 127.0.0.1:8765, opened in the browser (`--no-browser` to skip);
  token in .radar/session.json. `--execute` (real org only) lets approvals change
  GitHub using a separate GITHUB_WRITE_TOKEN.
- `python -m radar open`: sign a browser in to the running server again.
- Live page JS: no inline script, no innerHTML; server text only via textContent.

## Adding a check (signal)
1. New module `radar/signals/<area>/<name>.py` with `NAME = "<name>"` and `detect(...)`.
   Use an existing folder or a new one (e.g. `cloud/`, `network/`) with an `__init__.py`.
2. Add `"<name>": Severity.X` to `SIGNAL_SEVERITY` in config.py (and to
   `ALWAYS_URGENT_SIGNALS` if it should be). Thresholds go in config.py too.
3. Build Findings with `make_finding` and an Action (`make_action` / `event_action`);
   reason = what happened + why it matters, in plain English.
4. Tests at `tests/signals/<area>/test_<name>.py`: one case that fires, one similar
   case that does not. Add a labeled person to a scenario, then run `evaluate`.
The registry finds the module by itself; tests fail if step 2 or 4 is missing.

## Adding a source (AWS, Okta, a firewall...)
1. `radar/sources/<name>/vocab.py`: SOURCE, event kinds and action kinds as StrEnum
   with values `"<name>.<thing>"`, and which roles count as privileged.
2. `client.py` does all I/O; `normalize.py` turns payloads into Events and Grants
   (pure, tested on synthetic payloads). Match people through the roster.
3. Set `Grant.privileged` correctly and early_admin, unused_admin and
   access_above_peers work for the new source with no other change.
4. If it has privileged grants, its executor must implement `<name>.revoke_privilege`.
No change to models.py, engine.py or scoring.py should be needed; if it is, say why.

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
