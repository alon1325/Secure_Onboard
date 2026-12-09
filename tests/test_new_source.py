"""Adding a source needs no core changes.

A made-up "aws" source with privileged grants and its own event kinds goes
through the existing engine: the access signals fire per source, fixes are
simulated, and GitHub and AWS admin are never counted together.
"""

from radar.engine import analyze
from radar.models import Event, Level
from tests.helpers import NOW, admin_grant, days_ago, identity


def aws_event(actor: str, account: str, age: float) -> Event:
    return Event(
        id=f"aws-{actor}-{account}-{age}",
        actor_id=actor,
        kind="aws.console_login",  # a kind no signal knows: ignored, but counts as activity
        timestamp=days_ago(age),
        source="aws",
        resource=account,
        url="https://example.test/cloudtrail",
    )


def test_access_signals_work_for_a_new_source():
    # Joined 20 days ago; AWS admin on 4 accounts from day 2; only "prod" in use.
    accounts = ("prod", "staging", "billing", "sandbox")
    me = identity("u1", team="infra", grants=tuple(admin_grant(a, 18, "aws") for a in accounts))
    peers = [identity(f"p{i}", team="infra", grants=(admin_grant("prod", 10, "aws"),)) for i in range(3)]
    events = [aws_event("u1", "prod", 1)] + [aws_event(p.id, "prod", 1) for p in peers]

    cards = {c.identity_id: c for c in analyze([me, *peers], events, now=NOW)}
    card = cards["u1"]
    signals = {f.signal for f in card.findings}
    assert signals == {"early_admin", "unused_admin", "access_above_peers"}
    assert all(f.source == "aws" for f in card.findings)
    assert card.level is Level.REVIEW  # 3 + 1 + 3 = 7

    [fix] = card.fixes
    assert fix.kind == "aws.revoke_privilege"
    assert set(fix.drops_privilege) == set(accounts)
    assert card.points_after_fixes == 0
    assert "4 accounts" in next(f.reason for f in card.findings if f.signal == "access_above_peers")

    assert all(cards[p.id].level is Level.OK for p in peers)


def test_sources_are_compared_separately():
    # 2 GitHub admin + 2 AWS admin is not "4 admin" against peers with 1.
    me = identity(
        "u1", team="infra", admin_repos={"acme/a": 10, "acme/b": 10},
        grants=(admin_grant("prod", 10, "aws"), admin_grant("dev", 10, "aws")),
    )
    peers = [identity("p1", team="infra", admin_repos={"acme/a": 10})]
    [card, _] = analyze([me, *peers], [], now=NOW)
    assert "access_above_peers" not in {f.signal for f in card.findings}
