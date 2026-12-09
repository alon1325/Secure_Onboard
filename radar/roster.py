"""The roster: who the new hires are, from HR, not from any source.

Sources cannot tell us when someone joined or which team they are on (GitHub
has no join date), and each source knows a person by a different account. The
roster is the one place that says "this person, on this team, joined on this
day, is `dana-l` on GitHub and `dana@acme.com` on AWS".

CSV columns: id, name, team, joined (YYYY-MM-DD), then one column per source
named `<source>` holding the account id there (empty if none). Example:

    id,name,team,joined,github
    dana,Dana Levi,payments,2026-11-19,dana-l

A real roster is personal data: keep it out of git (see .gitignore).
"""

from __future__ import annotations

import csv
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from radar.models import Identity

REQUIRED = ("id", "name", "team", "joined")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,99}$")


class RosterError(ValueError):
    pass


def parse_roster(rows: Iterable[dict[str, str]]) -> list[Identity]:
    people: list[Identity] = []
    seen: set[str] = set()
    for line, row in enumerate(rows, start=2):
        missing = [c for c in REQUIRED if not (row.get(c) or "").strip()]
        if missing:
            raise RosterError(f"line {line}: missing {', '.join(missing)}")
        pid = row["id"].strip()
        if not _ID.match(pid):
            raise RosterError(f"line {line}: invalid id")
        if pid in seen:
            raise RosterError(f"line {line}: duplicate id {pid!r}")
        seen.add(pid)
        try:
            joined = datetime.strptime(row["joined"].strip(), "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            raise RosterError(f"line {line}: joined must be YYYY-MM-DD") from None
        accounts = {}
        for col, value in row.items():
            if col in REQUIRED or col is None:
                continue
            value = (value or "").strip()
            if value:
                if not _ID.match(value):
                    raise RosterError(f"line {line}: invalid {col} account")
                accounts[col.strip()] = value
        people.append(
            Identity(
                id=pid,
                name=row["name"].strip(),
                team=row["team"].strip(),
                joined_at=joined,
                accounts=accounts,
            )
        )
    return people


def load_roster(path: Path) -> list[Identity]:
    with path.open(newline="", encoding="utf-8") as f:
        return parse_roster(csv.DictReader(f))


def account_index(people: Iterable[Identity], source: str) -> dict[str, str]:
    """account id in `source` -> canonical identity id (case-insensitive for logins)."""
    return {p.accounts[source].lower(): p.id for p in people if source in p.accounts}
