from radar.engine import analyze, apply_actions
from radar.models import Action, Level, revoke_privilege_kind
from radar.scenarios.demo_org import build_demo_org
from radar.scenarios.edge_cases import build_edge_cases
from radar.sources.github.vocab import GitHubAction, GitHubEvent
from tests.helpers import NOW, admin_grant, event, identity

REVOKE = revoke_privilege_kind("github")


def test_apply_actions_lowers_only_named_resources():
    me = identity(admin_repos={"acme/a": 10, "acme/b": 10})
    action = Action(REVOKE, "github", "u1", "x", drops_privilege=("acme/a",))
    after = apply_actions(me, [action])
    assert [g.resource for g in after.privileged_grants()] == ["acme/b"]
    assert len(after.grants) == 2  # the grant stays, only its privilege goes
    assert len(me.privileged_grants()) == 2  # original untouched


def test_apply_actions_respects_the_source():
    # Same resource name in another source is a different grant.
    me = identity(admin_repos={"prod": 10}, grants=(admin_grant("prod", 10, source="aws"),))
    action = Action(REVOKE, "github", "u1", "x", drops_privilege=("prod",))
    after = apply_actions(me, [action])
    assert [g.source for g in after.privileged_grants()] == ["aws"]


def test_apply_actions_ignores_other_identities():
    me = identity(admin_repos={"acme/a": 10})
    action = Action(REVOKE, "github", "someone-else", "x", drops_privilege=("acme/a",))
    assert apply_actions(me, [action]) is me


def test_resolving_an_event_clears_its_finding():
    me = identity()
    e = event(GitHubEvent.COLLABORATOR_ADDED, invitee="ext", external=True, permission="write")
    [card] = analyze([me], [e], now=NOW)
    assert card.level is Level.REVIEW
    [fix] = card.fixes
    assert fix.kind == GitHubAction.REMOVE_COLLABORATOR
    assert fix.subject == "ext" and fix.event_ids == (e.id,)
    assert card.points_after_fixes == 0


def test_admin_sprawl_needs_two_actions_not_three():
    org = build_demo_org(NOW)
    omer = org.storyline("admin-sprawl").identity
    [card] = [c for c in analyze(org.identities, org.events, now=NOW) if c.identity_id == omer.id]
    kinds = sorted(a.kind for a in card.fixes)
    assert kinds == ["github.remove_collaborator", "github.revoke_privilege"]
    [revoke] = [a for a in card.fixes if a.kind == REVOKE]
    assert set(revoke.drops_privilege) == {g.resource for g in omer.privileged_grants()}
    assert card.points_after_fixes == 0


def test_peer_fix_keeps_the_most_recently_used_repos():
    org = build_edge_cases(NOW)
    rotem = org.storyline("admin-outlier-small-team").identity
    [card] = [c for c in analyze(org.identities, org.events, now=NOW) if c.identity_id == rotem.id]
    [action] = card.fixes
    assert action.kind == REVOKE
    assert len(action.drops_privilege) == 1  # 3 admin repos, at most 2 allowed
    assert "keeping admin on" in action.description
    assert card.points_after_fixes == 0
