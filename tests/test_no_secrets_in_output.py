"""Guard rail from CLAUDE.md: nothing that looks like a credential ever reaches output."""

import re

from radar.cli import main
from radar.engine import analyze
from radar.scenarios.demo_org import build_demo_org
from tests.helpers import NOW

CREDENTIAL_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),  # GitHub tokens
    re.compile(r"\bsk_(live|test)_[A-Za-z0-9]{10,}"),  # Stripe keys
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


def assert_clean(text: str) -> None:
    for pattern in CREDENTIAL_PATTERNS:
        assert not pattern.search(text), f"credential-like text matched {pattern.pattern}"


def test_patterns_catch_a_real_looking_key():
    # Self-check so the guard can't silently rot. Built at runtime so the
    # literal never appears in the repo.
    fake = "AKIA" + "Z" * 16
    assert CREDENTIAL_PATTERNS[0].search(fake)


def test_cli_output_has_no_credentials(capsys):
    main(["score-demo"])
    assert_clean(capsys.readouterr().out)


def test_findings_and_events_have_no_credentials():
    org = build_demo_org(NOW)
    assert_clean(repr(org.events))
    for card in analyze(org.identities, org.events, now=NOW):
        assert_clean(repr(card.findings))
