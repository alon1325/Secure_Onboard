"""Local state that must survive between runs: first-seen times of grants.

Stored as JSON under .radar/ (git-ignored). Holds grant keys
("github:<repo>:<login>:<role>") and timestamps only: no tokens, no secrets.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

DEFAULT_DIR = Path(".radar")
# Written by `radar serve` (URL and run token), read by `radar open`.
SESSION_FILE = DEFAULT_DIR / "session.json"


def load_first_seen(path: Path) -> dict[str, datetime]:
    if not path.is_file():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {k: datetime.fromisoformat(v) for k, v in raw.items()}


def save_first_seen(path: Path, first_seen: dict[str, datetime]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(
        json.dumps({k: v.isoformat() for k, v in sorted(first_seen.items())}, indent=1),
        encoding="utf-8",
    )
    os.replace(tmp, path)
