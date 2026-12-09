"""Demo org: 12 new hires in 3 teams, with 3 risky storylines.

Every date is an offset from `now`, so the demo looks the same whichever day
it runs. Each person carries the level we expect the engine to assign, so
tests and the evaluator can check detection and false positives.

Storylines
  1. leaked-aws-key       dana-l (payments) pushes an AWS key on day 3.
  2. admin-sprawl         omer-k (platform) is admin on 6 repos while teammates
                          have 1, and invites an outside account.
  3. pipeline-bypass      shira-b (growth) edits the deploy workflow and merges
                          a PR without review in the same week.
Everyone else is clean, a near-miss of some signal, or has one mild finding.
"""

from __future__ import annotations

from datetime import datetime

from radar.models import Level
from radar.scenarios.base import Scenario, ScenarioBuilder
from radar.sources.github.vocab import GitHubEvent

NAME = "demo"
ORG = "acme-demo"


def build_demo_org(now: datetime) -> Scenario:
    b = ScenarioBuilder(NAME, ORG, now)

    # --- payments ---------------------------------------------------------------
    # Storyline 1: AWS key leaked in a commit on day 3 (joined 20 days ago).
    dana = b.person(
        "dana-l", "Dana Levi", "payments", 20, Level.URGENT, storyline="leaked-aws-key"
    )
    b.push(dana, 17, "payments-api", "src/billing/client.py", "config/settings.py")
    b.event(
        dana,
        GitHubEvent.SECRET_SCANNING_ALERT,
        17,
        "payments-api",
        secret_type="AWS access key",
        resolution=None,
    )
    b.merge(dana, 12, "payments-api", 311, approvals=1)
    b.push(dana, 4, "payments-api", "src/billing/refunds.py")

    yossi = b.person(
        "yossi-a", "Yossi Amar", "payments", 20, Level.OK,
        admin={"payments-api": 10}, note="admin granted on day 10, used daily",
    )
    b.push(yossi, 6, "payments-api", "src/ledger.py")
    b.push(yossi, 1, "payments-api", "src/ledger.py")
    b.merge(yossi, 2, "payments-api", 318, approvals=2)

    noa = b.person("noa-s", "Noa Shalev", "payments", 14, Level.OK, note="clean")
    b.push(noa, 5, "payments-web", "web/checkout.tsx")
    b.merge(noa, 3, "payments-web", 77, approvals=1)

    amir = b.person(
        "amir-r", "Amir Rosen", "payments", 28, Level.OK,
        admin={"payments-legacy": 18},
        note="mild: admin on a legacy repo that was never touched (unused_admin)",
    )
    b.push(amir, 2, "payments-web", "web/cart.tsx")

    # --- platform ---------------------------------------------------------------
    # Storyline 2: admin on 6 repos from day 2 (teammates have 1) + external invite.
    omer = b.person(
        "omer-k", "Omer Katz", "platform", 18, Level.URGENT, storyline="admin-sprawl",
        admin={
            "platform-infra": 16,
            "platform-terraform": 16,
            "platform-k8s": 16,
            "platform-monitoring": 16,
            "platform-vault": 16,
            "platform-dns": 16,
        },
    )
    b.push(omer, 3, "platform-infra", "modules/vpc/main.tf")
    b.push(omer, 2, "platform-k8s", "charts/ingress/values.yaml")
    b.event(
        omer,
        GitHubEvent.COLLABORATOR_ADDED,
        5,
        "platform-terraform",
        invitee="freelance-ops-42",
        external=True,
        permission="write",
    )

    for login, name, repo in (
        ("tal-m", "Tal Mizrahi", "platform-infra"),
        ("maya-g", "Maya Golan", "platform-k8s"),
        ("eitan-b", "Eitan Barak", "platform-monitoring"),
    ):
        b.person(
            login, name, "platform", 25, Level.OK,
            admin={repo: 15}, note="one admin repo granted on day 10, in active use",
        )
        b.push(login, 2, repo, "README.md")
    b.event(
        "maya-g",
        GitHubEvent.COLLABORATOR_ADDED,
        8,
        "platform-k8s",
        invitee="eitan-b",
        external=False,
        permission="write",
    )  # near-miss: invites a colleague, not an outsider

    # --- growth -----------------------------------------------------------------
    # Storyline 3: deploy workflow edited and an unreviewed merge in the same week.
    shira = b.person(
        "shira-b", "Shira Ben-David", "growth", 22, Level.REVIEW, storyline="pipeline-bypass"
    )
    b.push(shira, 9, "growth-site", ".github/workflows/deploy.yml", "src/landing.tsx")
    b.merge(shira, 8, "growth-site", 205, approvals=0)
    b.push(shira, 3, "growth-site", "src/landing.tsx")

    roni = b.person(
        "roni-c", "Roni Cohen", "growth", 16, Level.OK,
        note="near-miss: secret alert closed as false positive",
    )
    b.push(roni, 10, "growth-analytics", "tests/fixtures/fake_keys.py")
    b.event(
        roni,
        GitHubEvent.SECRET_SCANNING_ALERT,
        10,
        "growth-analytics",
        secret_type="Stripe test key",
        resolution="false_positive",
    )

    lior = b.person(
        "lior-h", "Lior Hadad", "growth", 45, Level.OK,
        note="unreviewed merge 35 days ago, outside the 30-day window",
    )
    b.merge(lior, 35, "growth-site", 150, approvals=0)
    b.merge(lior, 6, "growth-site", 214, approvals=1)

    gal = b.person(
        "gal-p", "Gal Peretz", "growth", 9, Level.OK,
        note="near-miss: docs about workflows, not a workflow file",
    )
    b.push(gal, 4, "growth-site", "docs/github/workflows.md")
    b.merge(gal, 3, "growth-site", 220, approvals=1)

    return b.build()
