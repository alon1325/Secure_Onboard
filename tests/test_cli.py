from radar.cli import main, render_score_table
from radar.engine import analyze
from radar.scenarios.demo_org import build_demo_org
from tests.helpers import NOW


def test_table_lists_everyone_with_urgent_first():
    org = build_demo_org(NOW)
    out = render_score_table(org, analyze(org.identities, org.events, now=NOW), NOW)
    body = out.split("\n\n")[0].splitlines()[2:]
    assert len(body) == 12
    assert "URGENT" in body[0] and "URGENT" in body[1]
    assert "REVIEW" in body[2]
    assert all("OK" in line for line in body[3:])
    assert "What would bring them back to OK:" in out


def test_score_demo_command_runs(capsys):
    assert main(["score-demo"]) == 0
    out = capsys.readouterr().out
    assert "Dana Levi" in out and "Omer Katz" in out and "Shira Ben-David" in out
