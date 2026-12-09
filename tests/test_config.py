from radar import config
from radar.models import Severity


def test_severity_points_match_spec():
    assert config.SEVERITY_POINTS == {Severity.LOW: 1, Severity.MEDIUM: 3, Severity.HIGH: 6}


def test_every_signal_has_a_severity():
    expected = {
        "secret_pushed",
        "repo_made_public",
        "external_access_granted",
        "ci_config_changed",
        "unreviewed_merge",
        "early_admin",
        "unused_admin",
        "access_above_peers",
    }
    assert set(config.SIGNAL_SEVERITY) == expected
    assert config.ALWAYS_URGENT_SIGNALS <= expected


def test_level_thresholds_are_ordered():
    assert 0 < config.REVIEW_MIN_POINTS < config.URGENT_MIN_POINTS
