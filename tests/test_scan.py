from datetime import timedelta

from radar.cli import main
from radar.credentials import Secret
from radar.scan import render_scan, scan_github
from radar.sources.github.client import GitHubClient
from tests.helpers import NOW
from tests.sources.github.fake import FakeGitHub, Status
from tests.sources.github.test_source import LEAKED, TOKEN, routes
from tests.test_no_secrets_in_output import assert_clean

ROSTER = "id,name,team,joined,github\ndana,Dana Levi,payments,{d},dana-l\nomer,Omer Katz,platform,{d},omer-k\n"


def write_roster(tmp_path, joined_days_ago: int = 20):
    path = tmp_path / "roster.csv"
    joined = (NOW - timedelta(days=joined_days_ago)).date().isoformat()
    path.write_text(ROSTER.format(d=joined), encoding="utf-8")
    return path


def test_scan_scores_and_saves_first_seen(tmp_path):
    state = tmp_path / ".radar" / "first-seen.json"
    client = GitHubClient(Secret(TOKEN), transport=FakeGitHub(routes()))
    result = scan_github("acme", write_roster(tmp_path), NOW, state=state, client=client)
    assert {c.identity_id: c.level.value for c in result.cards} == {"dana": "urgent", "omer": "review"}
    assert state.is_file() and "omer-k" in state.read_text()
    assert TOKEN not in state.read_text()


def test_admin_seen_in_the_first_week_counts_as_early(tmp_path):
    # On a first scan GitHub gives no grant dates, so admin is dated "first seen".
    # For someone in their first week, that is still early_admin.
    client = GitHubClient(Secret(TOKEN), transport=FakeGitHub(routes()))
    result = scan_github("acme", write_roster(tmp_path, joined_days_ago=2), NOW,
                         state=tmp_path / "s.json", client=client)
    omer = next(c for c in result.cards if c.identity_id == "omer")
    assert "early_admin" in {f.signal for f in omer.findings}


def test_render_scan_shows_fixes_and_warnings_without_secrets(tmp_path):
    table = routes()
    table["/repos/acme/web/invitations"] = Status(404, {"message": "Not Found"})
    client = GitHubClient(Secret(TOKEN), transport=FakeGitHub(table))
    result = scan_github("acme", write_roster(tmp_path), NOW, state=tmp_path / "s.json", client=client)
    out = render_scan(result, NOW)
    assert "Dana Levi" in out and "URGENT" in out
    assert "each needs human approval" in out
    assert "acme/web invitations: not available (404)" in out
    assert LEAKED not in out and TOKEN not in out
    assert_clean(out)


def test_scan_command_fails_cleanly_without_a_token(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.chdir(tmp_path)  # no .env here
    assert main(["scan", "--org", "acme", "--roster", str(write_roster(tmp_path))]) == 2
    assert "GITHUB_TOKEN is not set" in capsys.readouterr().err
