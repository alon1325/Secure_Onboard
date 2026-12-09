from radar.cli import main
from radar.models import Level
from radar.scenarios import SCENARIOS
from radar.scenarios.base import ScenarioBuilder
from radar.scenarios.demo_org import build_demo_org
from radar.scenarios.evaluate import evaluate, render_report
from tests.helpers import NOW


def tiny_scenario():
    """One caught storyline, one miss, one false positive, one correct clean."""
    b = ScenarioBuilder("tiny", "acme-tiny", NOW)
    caught = b.person("caught", "Caught", "t", 10, Level.REVIEW, storyline="s1")
    b.merge(caught, 2, "repo", 1, approvals=0)
    b.person("missed", "Missed", "t", 10, Level.REVIEW, storyline="s2")
    noisy = b.person("noisy", "Noisy", "t", 10, Level.OK)
    b.merge(noisy, 2, "repo", 2, approvals=0)
    b.person("quiet", "Quiet", "t", 10, Level.OK)
    return b.build()


def test_metrics_on_a_known_scenario():
    report = evaluate([tiny_scenario()], NOW)
    assert [r.identity_id for r in report.detected] == ["caught"]
    assert [r.identity_id for r in report.false_positives] == ["noisy"]
    assert {r.identity_id for r in report.mismatches} == {"missed", "noisy"}
    assert report.total_fixes == 2  # one per flagged person


def test_render_labels_each_outcome():
    out = render_report(evaluate([tiny_scenario()], NOW))
    assert "Detection        1/2" in out
    assert "False positives  1/2" in out
    assert "MISSED" in out and "FALSE POSITIVE" in out


def test_demo_scenario_is_perfect():
    report = evaluate([build_demo_org(NOW)], NOW)
    assert len(report.detected) == len(report.storylines) == 3
    assert report.false_positives == []
    assert report.mismatches == []


def test_all_scenarios_match_their_labels():
    report = evaluate([build(NOW) for build in SCENARIOS.values()], NOW)
    assert [r.name for r in report.mismatches] == []


def test_every_registered_scenario_builds():
    for name, build in SCENARIOS.items():
        scenario = build(NOW)
        assert scenario.name == name
        assert len({p.identity.id for p in scenario.people}) == len(scenario.people)


def test_evaluate_command_runs(capsys):
    assert main(["evaluate"]) == 0
    assert "Detection" in capsys.readouterr().out
