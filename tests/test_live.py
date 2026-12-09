"""The live dashboard: browser sign-in, the page, and cookie-authenticated API calls."""

import re
from dataclasses import replace
from datetime import timedelta
from importlib import resources

import pytest

pytest.importorskip("fastapi")

from radar.server import LOGIN_CODE_TTL, SESSION_TTL, Sessions, Snapshot  # noqa: E402
from tests.asgi import request  # noqa: E402
from tests.helpers import NOW  # noqa: E402
from tests.test_server import TOKEN, Setup, demo_snapshot  # noqa: E402

OWN_ORIGIN = {"Origin": "http://127.0.0.1:8765"}
COOKIE = "radar_session_8765"


def sign_in(s) -> dict:
    code = s.app.state.sessions.issue_code()
    r = request(s.app, "GET", f"/login?code={code}")
    assert r.status == 303 and r.headers["location"] == "/"
    sid = re.match(rf"{COOKIE}=([^;]+)", r.headers["set-cookie"]).group(1)
    return {"Cookie": f"{COOKIE}={sid}"}


def browser_get(s, path, cookie):
    return request(s.app, "GET", path, headers=cookie)


def browser_post(s, path, body, cookie, origin=OWN_ORIGIN):
    return request(s.app, "POST", path, headers={**cookie, **origin}, json_body=body)


@pytest.fixture
def s(tmp_path):
    return Setup(tmp_path)


def first_fix_id(html: str) -> str:
    return re.search(r'data-action="([0-9a-f]{16})"', html).group(1)


# --- sign-in -------------------------------------------------------------------------


def test_sign_in_sets_a_strict_httponly_cookie(s):
    code = s.app.state.sessions.issue_code()
    r = request(s.app, "GET", f"/login?code={code}")
    assert r.status == 303
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie
    assert TOKEN not in r.headers["set-cookie"]


def test_sign_in_code_works_once(s):
    code = s.app.state.sessions.issue_code()
    assert request(s.app, "GET", f"/login?code={code}").status == 303
    assert request(s.app, "GET", f"/login?code={code}").status == 403


@pytest.mark.parametrize("code", ["", "nope", "x" * 65, TOKEN])
def test_bad_sign_in_codes_are_refused(s, code):
    r = request(s.app, "GET", f"/login?code={code}")
    assert r.status == 403
    assert "set-cookie" not in r.headers


def test_codes_and_sessions_expire():
    now = [NOW]
    sessions = Sessions(lambda: now[0])
    late = sessions.issue_code()
    now[0] += LOGIN_CODE_TTL + timedelta(seconds=1)
    assert sessions.redeem(late) is None
    sid = sessions.redeem(sessions.issue_code())
    assert sessions.valid(sid)
    now[0] += SESSION_TTL
    assert not sessions.valid(sid)


def test_login_code_endpoint_needs_the_run_token_not_a_cookie(s):
    cookie = sign_in(s)
    assert browser_post(s, "/api/login-code", {}, cookie).status == 403
    r = s.post("/api/login-code", {})
    assert r.status == 200
    url = r.json()["url"]
    assert url.startswith("http://127.0.0.1:8765/login?code=")
    assert request(s.app, "GET", url.removeprefix("http://127.0.0.1:8765")).status == 303


# --- the page --------------------------------------------------------------------------


def test_page_needs_a_signed_in_browser(s):
    r = request(s.app, "GET", "/")
    assert r.status == 401
    assert "python -m radar open" in r.body.decode()
    assert "Dana Levi" not in r.body.decode()
    r = request(s.app, "GET", "/", headers={"Cookie": f"{COOKIE}=forged"})
    assert r.status == 401


def test_page_shows_people_fixes_and_approve_buttons(s):
    r = browser_get(s, "/", sign_in(s))
    html = r.body.decode()
    assert r.status == 200
    assert "Dana Levi" in html and "Omer Katz" in html
    assert html.count('class="approve"') >= 3
    assert 'id="approver"' in html and 'id="refresh"' in html
    assert 'id="execute"' not in html  # dry-run-only server
    assert "only does dry runs" in html


def test_page_csp_allows_only_own_files_and_has_no_inline_script(s):
    r = browser_get(s, "/", sign_in(s))
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "connect-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp and "unsafe" not in csp
    assert r.headers["x-frame-options"] == "DENY"
    html = r.body.decode()
    assert re.findall(r"<script(?![^>]*\bsrc=)", html) == []  # every script is a file
    assert re.search(r"<[^>]*\son[a-z]+\s*=", html, re.IGNORECASE) is None  # no onclick= etc.


def test_page_shows_execute_switch_only_when_enabled(tmp_path):
    s = Setup(tmp_path, execute=True)
    html = browser_get(s, "/", sign_in(s)).body.decode()
    assert 'id="execute"' in html


def test_page_escapes_hostile_data(tmp_path):
    def hostile() -> Snapshot:
        snap = demo_snapshot()
        evil = "<script>alert(1)</script>"
        people = tuple(replace(i, name=evil if i.id == "dana-l" else i.name) for i in snap.identities)
        return replace(snap, identities=people, warnings=('<img src=x onerror="alert(2)">',))

    s = Setup(tmp_path, provider=hostile)
    html = browser_get(s, "/", sign_in(s)).body.decode()
    assert "<script>alert(1)" not in html and "&lt;script&gt;alert(1)" in html
    assert "<img src=x" not in html and "&lt;img src=x" in html


def test_evidence_is_linked_only_for_live_data(tmp_path):
    s = Setup(tmp_path)  # demo snapshot is not marked synthetic here: links on
    assert '<a href="https://github.com/' in browser_get(s, "/", sign_in(s)).body.decode()
    s = Setup(tmp_path, provider=lambda: replace(demo_snapshot(), synthetic=True))
    html = browser_get(s, "/", sign_in(s)).body.decode()
    assert '<a href="https://github.com/' not in html and "Synthetic demo data" in html


@pytest.mark.parametrize("path,ctype", [
    ("/static/live.js", "text/javascript"),
    ("/static/live.css", "text/css"),
    ("/static/style.css", "text/css"),
])
def test_static_files_are_served(s, path, ctype):
    r = request(s.app, "GET", path)
    assert r.status == 200 and r.headers["content-type"].startswith(ctype)


def test_favicon_is_an_empty_answer_not_a_404(s):
    assert request(s.app, "GET", "/favicon.ico").status == 204


@pytest.mark.parametrize("path", ["/static/server.py", "/static/..%2Fserver.py", "/static/export.py"])
def test_only_listed_static_files(s, path):
    assert request(s.app, "GET", path).status == 404


def test_script_never_builds_html_from_strings():
    js = resources.files("radar").joinpath("live.js").read_text(encoding="utf-8")
    for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert unsafe not in js


# --- API calls from the page -----------------------------------------------------------


def test_signed_in_browser_can_read_the_api(s):
    cookie = sign_in(s)
    assert browser_get(s, "/api/people", cookie).status == 200


def test_signed_in_browser_can_approve_a_dry_run(s):
    cookie = sign_in(s)
    aid = first_fix_id(browser_get(s, "/", cookie).body.decode())
    r = browser_post(s, f"/api/actions/{aid}/approve", {"approver": "Noa"}, cookie)
    assert r.status == 200 and r.json()["dry_run"] is True
    assert s.audit.entries()[-1]["approver"] == "Noa"
    assert s.github.calls == []  # nothing sent to GitHub


@pytest.mark.parametrize("origin", [{}, {"Origin": "http://localhost:5173"}, {"Origin": "null"}])
def test_cookie_alone_cannot_change_state_from_elsewhere(tmp_path, origin):
    # localhost:5173 is an allowed CORS origin here, yet still not this server's own page.
    s = Setup(tmp_path, origins=("http://localhost:5173",))
    cookie = sign_in(s)
    aid = first_fix_id(browser_get(s, "/", cookie).body.decode())
    r = browser_post(s, f"/api/actions/{aid}/approve", {"approver": "Noa"}, cookie, origin=origin)
    assert r.status == 403
    assert browser_post(s, "/api/refresh", {}, cookie, origin=origin).status == 403
    assert s.audit.entries() == []


def test_cookie_of_another_port_is_ignored(s):
    cookie = sign_in(s)
    other = {"Cookie": cookie["Cookie"].replace(COOKIE, "radar_session_9999")}
    assert browser_get(s, "/api/people", other).status == 401
