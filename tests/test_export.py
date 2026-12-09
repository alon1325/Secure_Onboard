import re

import pytest

from radar.cli import main
from radar.engine import analyze
from radar.export import (
    CSP,
    anchor_for,
    evidence,
    export_site,
    render_dashboard,
    signal_label,
)
from radar.models import Level
from radar.sources.github.vocab import GitHubEvent
from radar.scenarios.base import ScenarioBuilder
from radar.scenarios.demo_org import build_demo_org
from tests.helpers import NOW
from tests.test_no_secrets_in_output import assert_clean

HOSTILE = '<script>alert("x")</script>'


@pytest.fixture(scope="module")
def demo_html():
    org = build_demo_org(NOW)
    return render_dashboard(org, analyze(org.identities, org.events, now=NOW), NOW)


def hostile_org():
    b = ScenarioBuilder("hostile", "acme-test", NOW)
    who = b.person("evil-1", HOSTILE, '"><img src=x>', 10, Level.URGENT)
    b.event(who, GitHubEvent.SECRET_SCANNING_ALERT, 2, "repo", secret_type=HOSTILE, resolution=None)
    return b.build()


def test_lists_all_twelve_with_urgent_first(demo_html):
    rows = re.findall(r"<tr><td>(.*?)</td>.*?badge-(\w+)", demo_html)
    assert len(rows) == 12
    assert [lvl for _, lvl in rows[:3]] == ["urgent", "urgent", "review"]
    assert all(lvl == "ok" for _, lvl in rows[3:])
    for name in ("Dana Levi", "Omer Katz", "Shira Ben-David"):
        assert name in demo_html


def test_shows_reasons_and_fixes(demo_html):
    assert "pushed an AWS access key to payments-api" in demo_html
    assert "What would bring the score back to OK" in demo_html
    assert "Every fix needs a person to approve it" in demo_html


def test_page_is_locked_down(demo_html):
    assert f'content="{CSP}"' in demo_html
    assert "default-src 'none'" in CSP and "unsafe" not in CSP
    assert "<script" not in demo_html
    assert "style=" not in demo_html  # inline styles would need 'unsafe-inline'
    assert "Synthetic demo data" in demo_html


def test_evidence_is_text_not_links_by_default(demo_html):
    assert 'href="https://' not in demo_html
    assert "github.com/acme-demo/payments-api" in demo_html


def test_hostile_data_is_escaped():
    org = hostile_org()
    html = render_dashboard(org, analyze(org.identities, org.events, now=NOW), NOW)
    assert HOSTILE not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html


def test_evidence_links_only_https():
    assert evidence("javascript:alert(1)", link=True) == "<code>javascript:alert(1)</code>"
    assert 'href="https://github.com/a/b"' in evidence("https://github.com/a/b", link=True)


def test_signal_labels():
    assert signal_label("secret_pushed") == "Secret pushed"
    assert signal_label("ci_config_changed") == "CI config changed"


def test_anchor_falls_back_for_odd_logins():
    assert anchor_for("dana-l", 0) == "p-dana-l"
    assert anchor_for('x" onmouseover="', 4) == "p-4"


def test_export_writes_site(tmp_path):
    paths = export_site(tmp_path / "site", NOW)
    assert sorted(p.name for p in paths) == ["edge.html", "index.html", "style.css"]
    html = (tmp_path / "site" / "index.html").read_text(encoding="utf-8")
    assert "Dana Levi" in html
    assert ".badge" in (tmp_path / "site" / "style.css").read_text(encoding="utf-8")


def test_every_page_links_to_every_scenario(tmp_path):
    export_site(tmp_path, NOW)
    pages = {p.name: p.read_text(encoding="utf-8") for p in tmp_path.glob("*.html")}
    for name, html in pages.items():
        for other in pages:
            assert f'href="{other}"' in html
        current = re.findall(r'<a href="([^"]+)" class="current" aria-current="page">', html)
        assert current == [name]
    assert "Edge cases" in pages["edge.html"] and "Dana Levi" not in pages["edge.html"]


def test_export_of_one_scenario_has_no_switcher(tmp_path):
    export_site(tmp_path, NOW, scenarios=["edge"])
    html = (tmp_path / "index.html").read_text(encoding="utf-8")
    assert "Edge cases" in html and 'class="switcher"' not in html


@pytest.mark.parametrize("bad", [["github"], ["demo", "../evil"], []])
def test_export_refuses_anything_but_synthetic_scenarios(tmp_path, bad):
    with pytest.raises(ValueError):
        export_site(tmp_path, NOW, scenarios=bad)
    assert not list(tmp_path.iterdir())  # nothing written


def test_cli_demo_export_has_no_credentials(tmp_path, capsys):
    assert main(["demo", "--export", str(tmp_path)]) == 0
    assert_clean(capsys.readouterr().out)
    for path in tmp_path.iterdir():
        assert_clean(path.read_text(encoding="utf-8"))
