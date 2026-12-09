"""Credentials: read only from the environment or a .env file, never printable.

`Secret` hides its value from str(), repr(), f-strings, logs and tracebacks;
code that really needs the value calls `.reveal()` at the single point of use
(an HTTP header). No other module reads tokens.
"""

from __future__ import annotations

import os
from pathlib import Path


class Secret:
    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not value:
            raise ValueError("empty secret")
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret('***')"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)

    def __reduce__(self):  # no pickling a token to disk by accident
        raise TypeError("Secret cannot be pickled")


class MissingSecret(LookupError):
    pass


def parse_dotenv(text: str) -> dict[str, str]:
    """Minimal .env parser: KEY=VALUE lines, # comments, optional quotes."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        out[key] = value
    return out


def get_secret(name: str, dotenv: Path | None = Path(".env")) -> Secret:
    """Environment first, then .env. The error names the variable, never a value."""
    value = os.environ.get(name)
    if not value and dotenv is not None and dotenv.is_file():
        value = parse_dotenv(dotenv.read_text(encoding="utf-8")).get(name)
    if not value:
        raise MissingSecret(f"{name} is not set (environment or .env)")
    return Secret(value)
