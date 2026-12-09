"""Local API for the dashboard: read scores, approve fixes. Requires the
`server` extra (FastAPI + uvicorn); the rest of Radar does not.

Security model (CLAUDE.md):
- Binds to 127.0.0.1 only; `serve()` refuses any other host.
- A random token is created per run. Every /api request except /api/health
  must send it in `X-Radar-Token`; it is compared in constant time.
  The token is written to .radar/session.json (git-ignored), never printed.
- Host header must be this loopback address (blocks DNS rebinding). If an
  Origin header is present it must be listed (no wildcard CORS).
- Approving re-runs detection and only accepts an action that is still
  proposed right now; targets come from trusted data, not the request.
- Actions are dry runs unless the server was started with execution enabled
  AND the request asks for it. Every approval goes to the audit log.
- Strict security headers and a deny-all CSP: the API serves JSON only.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Sequence

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from radar.actions import Executor, UnsupportedAction, action_id, carry_out
from radar.audit import AuditLog
from radar.models import Action, Event, Identity
from radar.scoring import ScoreCard, points
from radar.state import DEFAULT_DIR

LOOPBACK = "127.0.0.1"
TOKEN_HEADER = "x-radar-token"
_ACTION_ID = re.compile(r"^[0-9a-f]{16}$")
_APPROVER = re.compile(r"^[\w .@'-]{1,64}$")
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
}


@dataclass(frozen=True)
class Snapshot:
    """One run of detection: what the API serves."""

    label: str  # e.g. "scenario: demo" or "github: acme"
    now: datetime
    identities: tuple[Identity, ...]
    events: tuple[Event, ...]
    cards: tuple[ScoreCard, ...]
    warnings: tuple[str, ...] = ()

    def person(self, pid: str) -> Identity | None:
        return next((i for i in self.identities if i.id == pid), None)

    def card(self, pid: str) -> ScoreCard | None:
        return next((c for c in self.cards if c.identity_id == pid), None)

    def proposed_actions(self) -> dict[str, Action]:
        """Every action proposed by a current finding, by id."""
        return {action_id(f.action): f.action for c in self.cards for f in c.findings}


Provider = Callable[[], Snapshot]


class ApproveRequest(BaseModel):
    approver: str = Field(min_length=1, max_length=64)
    dry_run: bool = True


def _summary(i: Identity, c: ScoreCard, now: datetime) -> dict:
    return {
        "id": i.id,
        "name": i.name,
        "team": i.team,
        "days_in": (now - i.joined_at).days,
        "points": c.points,
        "level": c.level.value,
        "signals": sorted({f.signal for f in c.findings}),
    }


def _action_json(a: Action, executable: bool) -> dict:
    return {
        "id": action_id(a),
        "kind": str(a.kind),
        "source": a.source,
        "description": a.description,
        "resources": list(a.resources),
        "executable": executable,
    }


def create_app(
    provider: Provider,
    *,
    token: str,
    executor: Executor,
    audit: AuditLog,
    port: int,
    allowed_origins: Sequence[str] = (),
    execute_enabled: bool = False,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> FastAPI:
    if len(token) < 32:
        raise ValueError("token too short")
    for origin in allowed_origins:
        if origin == "*" or not re.match(r"^https?://[\w.-]+(:\d+)?$", origin):
            raise ValueError(f"invalid allowed origin {origin!r}")
    allowed_hosts = {f"{LOOPBACK}:{port}", f"localhost:{port}"}
    own_origins = {f"http://{h}" for h in allowed_hosts}
    origins = set(allowed_origins) | own_origins

    app = FastAPI(title="Onboarding Radar", docs_url=None, redoc_url=None, openapi_url=None)
    state = {"snapshot": provider()}

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.headers.get("host", "") not in allowed_hosts:
            return JSONResponse({"detail": "bad host"}, status_code=400, headers=SECURITY_HEADERS)
        origin = request.headers.get("origin")
        if origin is not None and origin not in origins:
            return JSONResponse({"detail": "origin not allowed"}, status_code=403, headers=SECURITY_HEADERS)
        path = request.url.path
        if path.startswith("/api/") and path != "/api/health" and request.method != "OPTIONS":
            sent = request.headers.get(TOKEN_HEADER, "")
            if not secrets.compare_digest(sent.encode(), token.encode()):
                return JSONResponse({"detail": "missing or bad token"}, status_code=401, headers=SECURITY_HEADERS)
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=sorted(origins),
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-Radar-Token"],
        allow_credentials=False,
    )

    def snap() -> Snapshot:
        return state["snapshot"]

    @app.get("/api/health")
    def health() -> dict:
        return {"ok": True}

    @app.get("/api/people")
    def people() -> dict:
        s = snap()
        rows = [_summary(i, s.card(i.id), s.now) for i in s.identities]
        rows.sort(key=lambda r: ({"urgent": 0, "review": 1, "ok": 2}[r["level"]], -r["points"], r["name"]))
        return {"source": s.label, "generated_at": s.now.isoformat(), "warnings": list(s.warnings), "people": rows}

    @app.get("/api/people/{pid}")
    def person(pid: str) -> dict:
        s = snap()
        i, c = s.person(pid), s.card(pid)
        if i is None or c is None:
            raise HTTPException(404, "unknown person")
        return {
            **_summary(i, c, s.now),
            "findings": [
                {
                    "signal": f.signal,
                    "severity": f.severity.value,
                    "points": points(f),
                    "date": f.date.isoformat(),
                    "since": f.since.isoformat() if f.since else None,
                    "source": f.source,
                    "evidence_url": f.evidence_url,
                    "reason": f.reason,
                    "action_id": action_id(f.action),
                }
                for f in c.findings
            ],
            "fixes": [_action_json(a, _executable(a, i)) for a in c.fixes],
            "points_after_fixes": c.points_after_fixes,
        }

    def _executable(a: Action, i: Identity) -> bool:
        try:
            return any(not s.manual for s in executor.plan(a, i))
        except (UnsupportedAction, ValueError):
            return False

    @app.post("/api/refresh")
    def refresh() -> dict:
        state["snapshot"] = provider()
        return {"generated_at": snap().now.isoformat()}

    @app.post("/api/actions/{aid}/approve")
    def approve(aid: str, body: ApproveRequest) -> dict:
        if not _ACTION_ID.match(aid):
            raise HTTPException(400, "bad action id")
        if not _APPROVER.match(body.approver):
            raise HTTPException(400, "bad approver name")
        # Re-validate against a fresh run: only actions proposed *now* can be approved.
        fresh = provider()
        state["snapshot"] = fresh
        action = fresh.proposed_actions().get(aid)
        if action is None:
            raise HTTPException(409, "action is no longer proposed; refresh and review again")
        person = fresh.person(action.identity_id)
        if person is None:
            raise HTTPException(409, "person no longer in roster")
        dry_run = body.dry_run or not execute_enabled
        try:
            outcome = carry_out(executor, action, person, dry_run=dry_run)
        except (UnsupportedAction, ValueError) as e:
            raise HTTPException(422, str(e)) from None
        entry = audit.record(
            clock(),
            approver=body.approver,
            action_id=aid,
            kind=str(action.kind),
            identity_id=action.identity_id,
            resources=list(action.resources),
            dry_run=dry_run,
            executed=outcome.executed,
            steps=[s.description for s in outcome.steps],
            errors=outcome.errors,
        )
        return {
            "action_id": aid,
            "dry_run": dry_run,
            "executed": outcome.executed,
            "steps": [
                {"description": s.description, "method": s.method, "path": s.path, "manual": s.manual}
                for s in outcome.steps
            ],
            "errors": outcome.errors,
            "audited_at": entry["time"],
        }

    return app


def write_session(path: Path, url: str, token: str) -> None:
    """Hand the token to the dashboard through a git-ignored local file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"url": url, "token": token}), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def new_token() -> str:
    return secrets.token_urlsafe(32)


def serve(app: FastAPI, host: str, port: int) -> None:  # pragma: no cover - needs a socket
    if host != LOOPBACK:
        raise ValueError("Radar's server only binds to 127.0.0.1")
    import uvicorn

    uvicorn.run(app, host=host, port=port, log_level="warning", access_log=False)


SESSION_FILE = DEFAULT_DIR / "session.json"
