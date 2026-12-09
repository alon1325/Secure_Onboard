from datetime import datetime, timedelta, timezone

import pytest

from radar.engine import analyze
from radar.models import Level
from radar.scenarios.demo_org import build_demo_org
from radar.scoring import level_for_points
from tests.helpers import NOW


@pytest.fixture(scope="module")
def org():
    return build_demo_org(NOW)


@pytest.fixture(scope="module")
def cards(org):
    return {c.identity_id: c for c in analyze(org.identities, org.events, now=NOW)}


def signals_of(card):
    return {f.signal for f in card.findings}


def test_org_shape(org):
    assert len(org.people) == 12
    teams = {}
    for p in org.people:
        teams.setdefault(p.identity.team, []).append(p)
    assert sorted(teams) == ["growth", "payments", "platform"]
    assert all(len(members) == 4 for members in teams.values())
    assert sorted(p.storyline for p in org.people if p.storyline) == [
        "admin-sprawl",
        "leaked-aws-key",
        "pipeline-bypass",
    ]


def test_storyline_leaked_aws_key_is_urgent(org, cards):
    card = cards[org.storyline("leaked-aws-key").identity.id]
    assert card.level is Level.URGENT
    assert signals_of(card) == {"secret_pushed"}
    [f] = card.findings
    joined = org.storyline("leaked-aws-key").identity.joined_at
    assert (f.date - joined).days == 3
    assert "AWS access key" in f.reason


def test_storyline_admin_sprawl_is_urgent(org, cards):
    card = cards[org.storyline("admin-sprawl").identity.id]
    assert card.level is Level.URGENT
    assert {"access_above_peers", "external_access_granted"} <= signals_of(card)
    assert card.points >= 8


def test_storyline_pipeline_bypass_needs_review(org, cards):
    card = cards[org.storyline("pipeline-bypass").identity.id]
    assert card.level is Level.REVIEW
    assert signals_of(card) == {"ci_config_changed", "unreviewed_merge"}
    ci, merge = card.findings
    assert abs((merge.date - ci.date).days) < 7  # same week


def test_every_person_reaches_expected_level(org, cards):
    actual = {p.identity.id: cards[p.identity.id].level for p in org.people}
    expected = {p.identity.id: p.expected for p in org.people}
    assert actual == expected


def test_only_the_three_storylines_are_above_ok(org, cards):
    flagged = {i for i, c in cards.items() if c.level is not Level.OK}
    storylines = {p.identity.id for p in org.people if p.storyline}
    assert flagged == storylines


def test_fixes_bring_every_storyline_back_to_ok(org, cards):
    for p in org.people:
        if p.storyline:
            card = cards[p.identity.id]
            assert card.fixes
            assert level_for_points(card.points_after_fixes) is Level.OK


def test_every_finding_is_explained(cards):
    for card in cards.values():
        for f in card.findings:
            assert f.reason and f.fix and f.source
            assert f.evidence_url.startswith("https://github.com/")


@pytest.mark.parametrize("offset_days", [0, 1, 137])
def test_demo_is_stable_whatever_day_it_runs(offset_days):
    now = datetime(2027, 3, 15, 9, 30, tzinfo=timezone.utc) + timedelta(days=offset_days)
    org = build_demo_org(now)
    cards = {c.identity_id: c for c in analyze(org.identities, org.events, now=now)}
    assert {p.identity.id: cards[p.identity.id].level for p in org.people} == {
        p.identity.id: p.expected for p in org.people
    }
