"""Server security and the approve flow, called in-process (no network)."""

import json

import pytest

pytest.importorskip("fastapi")

from radar.actions import GitHubExecutor, action_id  # noqa: E402
from radar.audit import AuditLog  # noqa: E402
from radar.credentials import Secret  # noqa: E402
from radar.engine import analyze  # noqa: E402
from radar.scenarios.demo_org import build_demo_org  # noqa: E402
from radar.server import Snapshot, create_app, serve, write_session  # noqa: E402
from radar.sources.github.client import GitHubClient  # noqa: E402
from tests.asgi import request  # noqa: E402
from tests.helpers import NOW  # noqa: E402
from tests.sources.github.fake import FakeGitHub, Status  # noqa: E402
from tests.test_no_secrets_in_output import assert_clean  # noqa: E402

TOKEN = "t" * 43
WRITE_TOKEN = "write-token-value-789"
AUTH = {"X-Radar-Token": TOKEN}


def demo_snapshot() -> Snapshot:
    org = build_demo_org(NOW)
    cards = analyze(org.identities, org.events, now=NOW)
    return Snapshot("scenario: demo", NOW, tuple(org.identities), org.events, tuple(cards))


class Setup:
    def __init__(self, tmp_path, *, execute=False, provider=None, origins=()):
        self.github = FakeGitHub({})  # records every call the executor makes
        self.audit = AuditLog(tmp_path / "audit.log")
        executor = GitHubExecutor(lambda: GitHubClient(Secret(WRITE_TOKEN), transport=self.github))
        self.app = create_app(
            provider or demo_snapshot, token=TOKEN, executor=executor, audit=self.audit,
            port=8765, allowed_origins=origins, execute_enabled=execute, clock=lambda: NOW,
        )

    def get(self, path, **kw):
        return request(self.app, "GET", path, headers={**AUTH, **kw.pop("headers", {})}, **kw)

    def post(self, path, body, **kw):
        return request(self.app, "POST", path, headers={**AUTH, **kw.pop("headers", {})}, json_body=body, **kw)


@pytest.fixture
def s(tmp_path):
    return Setup(tmp_path)


def fix_ids(s, pid):
    return {f["kind"]: f for f in s.get(f"/api/people/{pid}").json()["fixes"]}


# --- access control ----------------------------------------------------------------


def test_health_needs_no_token(s):
    assert request(s.app, "GET", "/api/health").status == 200


@pytest.mark.parametrize("headers", [{}, {"X-Radar-Token": "wrong"}, {"X-Radar-Token": TOKEN[:-1]}])
def test_api_needs_the_run_token(s, headers):
    r = request(s.app, "GET", "/api/people", headers=headers)
    assert r.status == 401
    r = request(s.app, "POST", "/api/refresh", headers=headers)
    assert r.status == 401


def test_rejects_foreign_host_header(s):
    assert s.get("/api/people", host="evil.example:8765").status == 400
    assert s.get("/api/people", host="localhost:8765").status == 200


def test_rejects_unknown_origin_and_allows_listed_one(tmp_path):
    s = Setup(tmp_path, origins=("http://localhost:5173",))
    assert s.get("/api/people", headers={"Origin": "https://evil.example"}).status == 403
    ok = s.get("/api/people", headers={"Origin": "http://localhost:5173"})
    assert ok.status == 200
    assert ok.headers["access-control-allow-origin"] == "http://localhost:5173"


def test_security_headers_on_every_response(s):
    for r in (s.get("/api/people"), request(s.app, "GET", "/api/people")):
        assert r.headers["content-security-policy"].startswith("default-src 'none'")
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["cache-control"] == "no-store"


def test_no_api_docs_exposed(s):
    assert s.get("/docs").status == 404
    assert s.get("/openapi.json").status == 404


def test_create_app_refuses_weak_settings(tmp_path):
    kw = dict(executor=None, audit=AuditLog(tmp_path / "a.log"), port=8765)
    with pytest.raises(ValueError):
        create_app(demo_snapshot, token="short", **kw)
    with pytest.raises(ValueError):
        create_app(demo_snapshot, token=TOKEN, allowed_origins=("*",), **kw)


def test_serve_refuses_non_loopback_hosts(s):
    for host in ("0.0.0.0", "192.168.1.10", "localhost"):
        with pytest.raises(ValueError):
            serve(s.app, host, 8765)


def test_session_file_holds_token(tmp_path):
    path = tmp_path / ".radar" / "session.json"
    write_session(path, "http://127.0.0.1:8765", TOKEN)
    assert json.loads(path.read_text()) == {"url": "http://127.0.0.1:8765", "token": TOKEN}


# --- reading --------------------------------------------------------------------------


def test_people_lists_everyone_urgent_first(s):
    body = s.get("/api/people").json()
    assert body["source"] == "scenario: demo"
    assert len(body["people"]) == 12
    assert [p["level"] for p in body["people"][:3]] == ["urgent", "urgent", "review"]


def test_person_detail_has_findings_and_fixes(s):
    omer = s.get("/api/people/omer-k").json()
    assert omer["points"] == 13 and omer["points_after_fixes"] == 0
    assert {f["signal"] for f in omer["findings"]} >= {"access_above_peers", "external_access_granted"}
    fixes = fix_ids(s, "omer-k")
    assert fixes["github.revoke_privilege"]["executable"] is True
    dana = fix_ids(s, "dana-l")
    assert dana["github.rotate_secret"]["executable"] is False  # a human rotates keys
    assert s.get("/api/people/nobody").status == 404


def test_responses_contain_no_credentials(s):
    for path in ("/api/people", "/api/people/dana-l", "/api/people/omer-k"):
        r = s.get(path)
        assert TOKEN not in r.body.decode()
        assert_clean(r.body.decode())


# --- approving --------------------------------------------------------------------------


def test_approve_is_a_dry_run_by_default_and_audited(s):
    aid = fix_ids(s, "omer-k")["github.revoke_privilege"]["id"]
    r = s.post(f"/api/actions/{aid}/approve", {"approver": "Security Lead"})
    body = r.json()
    assert r.status == 200 and body["dry_run"] is True and body["executed"] is False
    assert len(body["steps"]) == 6 and all(st["method"] == "PUT" for st in body["steps"])
    assert s.github.calls == []  # nothing sent to GitHub
    [entry] = s.audit.entries()
    assert entry["approver"] == "Security Lead" and entry["dry_run"] is True
    assert entry["action_id"] == aid
    assert TOKEN not in s.audit.path.read_text() and WRITE_TOKEN not in s.audit.path.read_text()


def test_execution_needs_server_flag_and_request(tmp_path):
    off = Setup(tmp_path / "off")
    aid = fix_ids(off, "omer-k")["github.remove_collaborator"]["id"]
    r = off.post(f"/api/actions/{aid}/approve", {"approver": "lead", "dry_run": False})
    assert r.json()["dry_run"] is True and off.github.calls == []

    on = Setup(tmp_path / "on", execute=True)
    on.github.routes = {"DELETE /repos/acme-demo/platform-terraform/collaborators/freelance-ops-42": Status(204)}
    r = on.post(f"/api/actions/{aid}/approve", {"approver": "lead", "dry_run": False})
    body = r.json()
    assert body["executed"] is True and body["errors"] == []
    [call] = on.github.calls
    assert call.method == "DELETE"
    assert call.headers["Authorization"] == f"Bearer {WRITE_TOKEN}"
    assert on.audit.entries()[0]["executed"] is True


def test_manual_actions_are_recorded_not_executed(tmp_path):
    s = Setup(tmp_path, execute=True)
    aid = fix_ids(s, "dana-l")["github.rotate_secret"]["id"]
    body = s.post(f"/api/actions/{aid}/approve", {"approver": "lead", "dry_run": False}).json()
    assert body["executed"] is False and body["steps"][0]["manual"] is True
    assert s.github.calls == []


def test_approve_rejects_unknown_stale_or_malformed_ids(tmp_path):
    snapshots = [demo_snapshot()]
    s = Setup(tmp_path, provider=lambda: snapshots[-1])
    aid = fix_ids(s, "omer-k")["github.revoke_privilege"]["id"]
    assert s.post("/api/actions/not-hex/approve", {"approver": "lead"}).status == 400
    assert s.post("/api/actions/0123456789abcdef/approve", {"approver": "lead"}).status == 409

    # The org changed since the page was loaded: the action is no longer proposed.
    stale = demo_snapshot()
    stale_cards = tuple(c for c in stale.cards if c.identity_id != "omer-k")
    snapshots.append(Snapshot(stale.label, NOW, stale.identities, stale.events, stale_cards))
    assert s.post(f"/api/actions/{aid}/approve", {"approver": "lead"}).status == 409


def test_approve_validates_the_approver(s):
    aid = fix_ids(s, "omer-k")["github.revoke_privilege"]["id"]
    assert s.post(f"/api/actions/{aid}/approve", {"approver": "<script>"}).status == 400
    assert s.post(f"/api/actions/{aid}/approve", {"approver": ""}).status == 422
    assert s.post(f"/api/actions/{aid}/approve", {}).status == 422


def test_action_ids_are_stable_and_ignore_wording():
    from dataclasses import replace

    card = next(c for c in demo_snapshot().cards if c.findings)
    a = card.findings[0].action
    assert action_id(a) == action_id(replace(a, description="different words"))
    assert action_id(a) != action_id(replace(a, resources=("other/repo",)))
