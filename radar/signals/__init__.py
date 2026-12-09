"""Signal registry, discovered automatically.

Every module under radar/signals/ (any subfolder, names not starting with "_")
that defines NAME and

    detect(identity, events, peers, *, now) -> list[Finding]

is a signal. `peers` are the other members of the identity's team. To add a
signal, drop a module in the right folder and give NAME a severity in
config.SIGNAL_SEVERITY; tests fail until both exist and the signal has a test
file at tests/signals/<folder>/test_<module>.py.
"""

from __future__ import annotations

import importlib
import pkgutil
from datetime import datetime
from types import ModuleType
from typing import Callable, Iterable, Sequence

from radar.models import Event, Finding, Identity

Detector = Callable[..., list[Finding]]


def _discover() -> dict[str, ModuleType]:
    found: dict[str, ModuleType] = {}
    for info in pkgutil.walk_packages(__path__, prefix=f"{__name__}."):
        if any(part.startswith("_") for part in info.name.split(".")[2:]):
            continue
        module = importlib.import_module(info.name)
        if info.ispkg or not hasattr(module, "detect"):
            continue
        name = getattr(module, "NAME", None)
        if not name:
            raise RuntimeError(f"signal module {info.name} has detect() but no NAME")
        if name in found:
            raise RuntimeError(f"duplicate signal name {name!r} in {info.name}")
        found[name] = module
    return dict(sorted(found.items()))


SIGNAL_MODULES: dict[str, ModuleType] = _discover()
ALL_SIGNALS: dict[str, Detector] = {name: m.detect for name, m in SIGNAL_MODULES.items()}


def run_all(
    identity: Identity,
    events: Iterable[Event],
    peers: Sequence[Identity],
    *,
    now: datetime,
) -> list[Finding]:
    events = list(events)
    findings: list[Finding] = []
    for detect in ALL_SIGNALS.values():
        findings.extend(detect(identity, events, peers, now=now))
    return sorted(findings, key=lambda f: (f.date, f.signal))
