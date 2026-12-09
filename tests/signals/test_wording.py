"""Reasons are read by non-specialists: short, no org prefixes, what + why."""

import pytest

from radar import config
from radar.engine import analyze
from radar.scenarios.demo_org import ORG, build_demo_org
from radar.signals._common import fmt_date, plural, resource_list, short_name
from radar.signals.github.secret_pushed import article
from tests.helpers import NOW


@pytest.mark.parametrize(
    "repos, expected",
    [
        ([], ""),
        (["acme/a"], "a"),
        (["acme/a", "acme/b"], "a and b"),
        (["acme/a", "acme/b", "acme/c"], "a, b and c"),
        ([f"acme/r{i}" for i in range(6)], "6 repositories: r0, r1, r2 and 3 more"),
    ],
)
def test_resource_list(repos, expected):
    assert resource_list(repos, "repository") == expected


def test_plural():
    assert plural("repository", 2) == "repositories"
    assert plural("repository", 1) == "repository"
    assert plural("AWS account", 3) == "AWS accounts"
    assert plural("gateway", 2) == "gateways"


def test_short_name_and_date():
    assert short_name("acme-demo/payments-api") == "payments-api"
    assert short_name("payments-api") == "payments-api"
    assert fmt_date(NOW) == "1 Jun 2026"


def test_article():
    assert article("AWS access key") == "an AWS access key"
    assert article("Stripe key") == "a Stripe key"


@pytest.fixture(scope="module")
def demo_findings():
    org = build_demo_org(NOW)
    cards = analyze(org.identities, org.events, now=NOW)
    findings = [f for c in cards for f in c.findings]
    assert len({f.signal for f in findings}) >= 6  # covers most signals
    return findings


def test_reasons_are_short(demo_findings):
    for f in demo_findings:
        assert len(f.reason) <= config.REASON_MAX_CHARS, f.reason


def test_reasons_and_fixes_drop_the_org_prefix(demo_findings):
    for f in demo_findings:
        assert f"{ORG}/" not in f.reason
        assert f"{ORG}/" not in f.fix


def test_reasons_say_what_and_why(demo_findings):
    # Two sentences: what happened, then why it matters.
    for f in demo_findings:
        assert f.reason.count(". ") >= 1 and f.reason.endswith("."), f.reason
