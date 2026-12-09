"""`radar open`: asks the running server for a one-time sign-in link."""

import json

import pytest

from radar import cli
from radar.cli import login_link

TOKEN = "t" * 43
URL = "http://127.0.0.1:8765"
LINK = f"{URL}/login?code=abc"


def session(tmp_path, url=URL, token=TOKEN):
    path = tmp_path / "session.json"
    path.write_text(json.dumps({"url": url, "token": token}), encoding="utf-8")
    return path


def test_asks_the_server_with_the_run_token(tmp_path):
    calls = []

    def post(url, headers):
        calls.append((url, headers))
        return {"url": LINK}

    assert login_link(session(tmp_path), post) == LINK
    assert calls == [(f"{URL}/api/login-code", {"X-Radar-Token": TOKEN})]


def test_no_session_file_means_no_server(tmp_path):
    with pytest.raises(RuntimeError, match="radar serve"):
        login_link(tmp_path / "missing.json", lambda *a: pytest.fail("must not call"))


@pytest.mark.parametrize("url", ["http://evil.example:8765", "https://127.0.0.1:8765", "http://127.0.0.1:8765/x"])
def test_never_sends_the_token_off_loopback(tmp_path, url):
    with pytest.raises(RuntimeError):
        login_link(session(tmp_path, url=url), lambda *a: pytest.fail("must not call"))


def test_server_not_running_is_a_clear_error(tmp_path):
    def down(url, headers):
        raise ConnectionRefusedError

    with pytest.raises(RuntimeError, match="did not answer") as err:
        login_link(session(tmp_path), down)
    assert TOKEN not in str(err.value)


def test_refuses_a_link_to_somewhere_else(tmp_path):
    with pytest.raises(RuntimeError):
        login_link(session(tmp_path), lambda *a: {"url": "https://evil.example/login?code=x"})


def test_token_request_uses_no_proxy_and_follows_no_redirect():
    handlers = cli._NO_PROXY.handlers
    assert any(isinstance(h, cli._NoRedirects) for h in handlers)
    assert not any(type(h).__name__ == "HTTPRedirectHandler" for h in handlers)
    # ProxyHandler({}) replaces the env-var default and, having no proxies, adds none.
    assert not any(isinstance(h, cli.urllib.request.ProxyHandler) and h.proxies for h in handlers)


def test_open_command_sends_the_link_to_the_browser_not_the_terminal(monkeypatch, capsys):
    opened = []
    monkeypatch.setattr(cli, "login_link", lambda: LINK)
    monkeypatch.setattr(cli.webbrowser, "open", opened.append)
    assert cli.main(["open"]) == 0
    assert opened == [LINK]
    assert "code=" not in capsys.readouterr().out
