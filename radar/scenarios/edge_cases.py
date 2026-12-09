"""Edge cases: small labeled teams that pin down tuning decisions.

Each person here exists to make one decision visible in the evaluation. The
label is the outcome we *want*; if the engine disagrees, the evaluation shows
a miss or a false positive.

  data team    ariel-d  admin on 2 repos, teammates have none, all in active
                        use. Two admin repos is ordinary; we want OK.
  mobile team  rotem-a  admin on 3 repos, teammates have none. That is a
                        real outlier; we want REVIEW.
"""

from __future__ import annotations

from datetime import datetime

from radar.models import Level
from radar.scenarios.base import Scenario, ScenarioBuilder

NAME = "edge"
ORG = "acme-edge"


def build_edge_cases(now: datetime) -> Scenario:
    b = ScenarioBuilder(NAME, ORG, now)

    # --- data: two admin repos vs. a team with none -----------------------------
    ariel = b.person(
        "ariel-d", "Ariel Dor", "data", 24, Level.OK,
        admin={"data-pipeline": 14, "data-warehouse": 14},
        note="2 admin repos vs. teammates' 0, both used: ordinary",
    )
    b.push(ariel, 2, "data-pipeline", "dags/daily.py")
    b.push(ariel, 3, "data-warehouse", "models/orders.sql")
    for login, name in (("hila-s", "Hila Sasson"), ("ido-n", "Ido Navon")):
        b.person(login, name, "data", 21, Level.OK, note="clean")
        b.push(login, 4, "data-pipeline", "dags/weekly.py")

    # --- mobile: three admin repos vs. a team with none --------------------------
    rotem = b.person(
        "rotem-a", "Rotem Avraham", "mobile", 24, Level.REVIEW,
        storyline="admin-outlier-small-team",
        admin={"mobile-ios": 14, "mobile-android": 14, "mobile-api": 14},
        note="3 admin repos vs. teammates' 0",
    )
    for repo in ("mobile-ios", "mobile-android", "mobile-api"):
        b.push(rotem, 2, repo, "README.md")
    for login, name in (("yael-t", "Yael Tal"), ("ben-z", "Ben Zur")):
        b.person(login, name, "mobile", 19, Level.OK, note="clean")
        b.push(login, 5, "mobile-ios", "App/View.swift")

    return b.build()
