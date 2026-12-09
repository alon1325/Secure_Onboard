import pytest

from radar.models import Level
from radar.scoring import (
    fixes_to_ok,
    in_window,
    level_for,
    level_for_points,
    score_identity,
)
from tests.helpers import NOW, finding


@pytest.mark.parametrize(
    "points, expected",
    [
        (0, Level.OK),
        (2, Level.OK),
        (3, Level.REVIEW),
        (7, Level.REVIEW),
        (8, Level.URGENT),
        (40, Level.URGENT),
    ],
)
def test_level_boundaries(points, expected):
    assert level_for_points(points) is expected


def test_window_includes_day_30_and_excludes_day_31():
    assert in_window(finding("unused_admin", age_days=30), NOW)
    assert not in_window(finding("unused_admin", age_days=30.01), NOW)
    assert not in_window(finding("unused_admin", age_days=-1), NOW)  # future


def test_score_only_counts_last_30_days():
    findings = [
        finding("external_access_granted", age_days=10),  # 6
        finding("external_access_granted", age_days=45),  # outside window
    ]
    card = score_identity("u1", findings, NOW)
    assert card.points == 6
    assert card.level is Level.REVIEW
    assert len(card.findings) == 1


def test_score_ignores_other_identities():
    card = score_identity("u1", [finding("unreviewed_merge", identity_id="u2")], NOW)
    assert card.points == 0
    assert card.level is Level.OK


def test_always_urgent_overrides_low_point_total():
    assert level_for([finding("secret_pushed")]) is Level.URGENT
    assert level_for([finding("repo_made_public")]) is Level.URGENT


def test_high_severity_alone_is_not_always_urgent():
    # external_access_granted is high (6 points) but not in the always-urgent set
    assert level_for([finding("external_access_granted")]) is Level.REVIEW


def test_old_always_urgent_finding_no_longer_forces_urgent():
    card = score_identity("u1", [finding("secret_pushed", age_days=31)], NOW)
    assert card.level is Level.OK


def test_fixes_empty_when_already_ok():
    assert fixes_to_ok([finding("unused_admin"), finding("unused_admin")]) == []


def test_fixes_pick_the_fewest_findings():
    findings = [
        finding("unused_admin"),  # 1
        finding("unreviewed_merge"),  # 3
        finding("ci_config_changed"),  # 3
        finding("external_access_granted"),  # 6
    ]
    # total 13. Removing the 6 leaves 7 (review); removing a 3 as well leaves 4;
    # one more 3 leaves 1 -> OK. Three fixes, and no two-fix set gets to <= 2.
    fixes = fixes_to_ok(findings)
    assert [f.signal for f in fixes][0] == "external_access_granted"
    assert len(fixes) == 3
    remaining = [f for f in findings if f not in fixes]
    assert level_for(remaining) is Level.OK


def test_fixes_always_include_always_urgent_findings():
    findings = [finding("secret_pushed"), finding("unused_admin")]
    fixes = fixes_to_ok(findings)
    assert [f.signal for f in fixes] == ["secret_pushed"]


def test_scorecard_reports_points_after_fixes():
    findings = [finding("access_above_peers"), finding("external_access_granted")]
    card = score_identity("u1", findings, NOW)
    assert card.points == 9
    assert card.level is Level.URGENT
    assert card.points_after_fixes <= 2
    assert level_for_points(card.points_after_fixes) is Level.OK
