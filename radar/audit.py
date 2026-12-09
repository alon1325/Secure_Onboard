"""Append-only audit log of approvals (JSON Lines).

Records who approved which action, when, whether it ran or was a dry run, and
the outcome. Never tokens, never secret values: only ids, kinds, targets and
the step descriptions that were shown to the approver.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from radar.state import DEFAULT_DIR

DEFAULT_AUDIT = DEFAULT_DIR / "audit.log"


class AuditLog:
    def __init__(self, path: Path = DEFAULT_AUDIT) -> None:
        self.path = path
        self._lock = threading.Lock()

    def record(self, when: datetime, **entry: Any) -> dict:
        line = {"time": when.isoformat(), **entry}
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(line, sort_keys=True, default=str) + "\n")
        return line

    def entries(self) -> list[dict]:
        if not self.path.is_file():
            return []
        return [json.loads(l) for l in self.path.read_text(encoding="utf-8").splitlines() if l]
