"""Every tunable number in Onboarding Radar lives here.

Signal and scoring code import these names; they never hardcode weights,
thresholds or windows. Change a value here, rerun the scenario evaluation.
"""

from __future__ import annotations

from radar.models import Severity

# --- Points per finding --------------------------------------------------------
SEVERITY_POINTS: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 3,
    Severity.HIGH: 6,
}

# --- Levels: ok 0-2, review 3-7, urgent 8+ --------------------------------------
REVIEW_MIN_POINTS = 3
URGENT_MIN_POINTS = 8

# Only findings dated within this many days before "now" count toward the score.
SCORE_WINDOW_DAYS = 30

# "What lowers the score" tries every combination of up to this many candidate
# actions per person (2^12 = 4096 simulations), and falls back to greedy above.
FIX_SEARCH_MAX_ACTIONS = 12

# --- Signals --------------------------------------------------------------------
SIGNAL_SEVERITY: dict[str, Severity] = {
    "secret_pushed": Severity.HIGH,
    "repo_made_public": Severity.HIGH,
    "external_access_granted": Severity.HIGH,
    "ci_config_changed": Severity.MEDIUM,
    "unreviewed_merge": Severity.MEDIUM,
    "early_admin": Severity.MEDIUM,
    "unused_admin": Severity.LOW,
    "access_above_peers": Severity.MEDIUM,
}

# A single in-window finding from any of these makes the level urgent,
# whatever the point total.
ALWAYS_URGENT_SIGNALS: frozenset[str] = frozenset({"secret_pushed", "repo_made_public"})

# early_admin: admin granted less than this many days after joining.
EARLY_ADMIN_DAYS = 7

# unused_admin: admin held at least this long with no activity on that repo
# during the same trailing period.
UNUSED_ADMIN_DAYS = 14

# access_above_peers: admin repo count >= MULTIPLIER x team baseline, where the
# baseline is the median of the *other* team members, floored at MEDIAN_FLOOR,
# and the count is at least MIN_ADMIN_REPOS (2 admin repos alone is ordinary).
PEER_ADMIN_MULTIPLIER = 2
PEER_MEDIAN_FLOOR = 1
PEER_MIN_ADMIN_REPOS = 3

# --- Wording --------------------------------------------------------------------
# Reasons list at most this many repositories by name, then "and N more".
REASON_MAX_LISTED = 3
# Upper bound on a reason's length, enforced by tests.
REASON_MAX_CHARS = 240

# ci_config_changed: a pushed file path matching any of these prefixes/names.
CI_CONFIG_PATTERNS: tuple[str, ...] = (
    ".github/workflows/",
    ".github/actions/",
    ".gitlab-ci.yml",
    ".circleci/",
    "Jenkinsfile",
    "azure-pipelines.yml",
)
