"""Labeled synthetic orgs used for the offline demo and for evaluation."""

from __future__ import annotations

from datetime import datetime
from typing import Callable

from radar.scenarios.base import Scenario
from radar.scenarios.demo_org import build_demo_org
from radar.scenarios.edge_cases import build_edge_cases

SCENARIOS: dict[str, Callable[[datetime], Scenario]] = {
    "demo": build_demo_org,
    "edge": build_edge_cases,
}
