from radar.engine import analyze, apply_actions
from radar.models import Action, ActionKind, EventKind, Level
from radar.scenarios.demo_org import build_demo_org
from radar.scenarios.edge_cases import build_edge_cases
from tests.helpers import NOW, event, identity


def test_apply_actions_downgrades_only_named_repos():
    me = identity(admin_repos={"acme/a": 10, "acme/b": 10})
    action = Action(ActionKind.DOWNGRADE_ADMIN, "u1", "x", repos=("acme/a",))
    after = apply_actions(me, [action])
    assert [g.repo for g in after.admin_grants()] == ["acme/b"]
    assert {g.role for g in after.grants if g.repo == "acme/a"} == {"write"}
    assert me.admin_grants() and len(me.admin_grants()) == 2  # original untouched


def test_apply_actions_ignores_other_identities():
    me = identity(admin_repos={"acme/a": 10})
    action = Action(ActionKind.DOWNGRADE_ADMIN, "someone-else", "x", repos=("acme/a",))
    assert apply_actions(me, [action]) is me


def test_resolving_an_event_clears_its_finding():
    me = identity()
    e = event(EventKind.COLLABORATOR_INVITED, invitee="ext", external=True, permission="write")
    [card] = analyze([me], [e], now=NOW)
    assert card.level is Level.REVIEW
    [fix] = card.fixes
    assert fix.kind is ActionKind.REMOVE_COLLABORATOR
    assert fix.subject == "ext" and fix.event_ids == (e.id,)
    assert card.points_after_fixes == 0


def test_admin_sprawl_needs_two_actions_not_three():
    org = build_demo_org(NOW)
    omer = org.storyline("admin-sprawl").identity
    [card] = [c for c in analyze(org.identities, org.events, now=NOW) if c.identity_id == omer.id]
    kinds = sorted(a.kind.value for a in card.fixes)
    assert kinds == ["downgrade_admin", "remove_collaborator"]
    [downgrade] = [a for a in card.fixes if a.kind is ActionKind.DOWNGRADE_ADMIN]
    assert set(downgrade.repos) == {g.repo for g in omer.admin_grants()}
    assert card.points_after_fixes == 0


def test_peer_fix_keeps_the_most_recently_used_repos():
    org = build_edge_cases(NOW)
    rotem = org.storyline("admin-outlier-small-team").identity
    [card] = [c for c in analyze(org.identities, org.events, now=NOW) if c.identity_id == rotem.id]
    [action] = card.fixes
    assert action.kind is ActionKind.DOWNGRADE_ADMIN
    assert len(action.repos) == 1  # 3 admin repos, at most 2 allowed
    assert "keeping admin on" in action.description
    assert card.points_after_fixes == 0
