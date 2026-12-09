"""The signal registry is discovered; these tests keep it honest."""

from pathlib import Path

from radar import config
from radar.signals import ALL_SIGNALS, SIGNAL_MODULES

TESTS = Path(__file__).parent


def test_discovers_all_eight_signals():
    assert set(ALL_SIGNALS) == {
        "secret_pushed",
        "repo_made_public",
        "external_access_granted",
        "ci_config_changed",
        "unreviewed_merge",
        "early_admin",
        "unused_admin",
        "access_above_peers",
    }


def test_every_signal_has_a_severity_in_config_and_vice_versa():
    assert set(ALL_SIGNALS) == set(config.SIGNAL_SEVERITY)
    assert config.ALWAYS_URGENT_SIGNALS <= set(ALL_SIGNALS)


def test_every_signal_has_a_test_file_mirroring_its_module():
    for name, module in SIGNAL_MODULES.items():
        # radar.signals.<folder>.<module> -> tests/signals/<folder>/test_<module>.py
        parts = module.__name__.split(".")[2:]
        expected = TESTS.joinpath(*parts[:-1], f"test_{parts[-1]}.py")
        assert expected.exists(), f"signal {name!r} has no tests at {expected.relative_to(TESTS.parent)}"


def test_module_names_match_signal_names():
    for name, module in SIGNAL_MODULES.items():
        assert module.__name__.rsplit(".", 1)[-1] == name
