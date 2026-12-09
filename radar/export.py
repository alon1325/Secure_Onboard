"""Static, read-only dashboard for GitHub Pages.

The page is public, so it is built only from the labeled synthetic orgs in
`radar/scenarios/`: `export_site` takes scenario *names* and builds the data
itself, so there is no way to hand it data from a live source. Each scenario
gets its own page, and a switcher at the top links the pages together.

The HTML has no JavaScript and no inline styles, every value from the data is
escaped, and a strict Content-Security-Policy is set in a <meta> tag (GitHub
Pages cannot send headers). `render_dashboard` is pure: `now` is passed in.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from html import escape
from importlib import resources
from pathlib import Path
from typing import Callable, Sequence

from radar import config
from radar.engine import analyze
from radar.models import Action, Finding, Identity, Level
from radar.scenarios import SCENARIO_TITLES, SCENARIOS
from radar.scenarios.base import Scenario
from radar.scoring import ScoreCard, points
from radar.signals._common import fmt_date

CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; "
    "base-uri 'none'; form-action 'none'"
)

# GitHub login rules; anything else gets a positional anchor instead.
_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
# Scenario names become file names.
_SCENARIO_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")

_LEVEL_ORDER = {Level.URGENT: 0, Level.REVIEW: 1, Level.OK: 2}
_LEVEL_LABEL = {Level.URGENT: "Urgent", Level.REVIEW: "Review", Level.OK: "OK"}
_LEVEL_ICON = {Level.URGENT: "▲", Level.REVIEW: "◆", Level.OK: "✓"}
_DASH = "–"
_ACRONYMS = {"ci", "aws"}
_ARROW = "→"


@dataclass(frozen=True)
class NavItem:
    """One entry in the scenario switcher."""

    href: str
    title: str
    summary: str
    current: bool = False


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def scenario_title(name: str) -> tuple[str, str]:
    return SCENARIO_TITLES.get(name, (name.replace("-", " ").capitalize(), ""))


def _nav(items: Sequence[NavItem]) -> str:
    if len(items) < 2:
        return ""
    links = []
    for item in items:
        current = ' class="current" aria-current="page"' if item.current else ""
        summary = f'<span class="nav-summary">{_e(item.summary)}</span>' if item.summary else ""
        links.append(
            f'<li><a href="{_e(item.href)}"{current}>'
            f'<span class="nav-title">{_e(item.title)}</span>{summary}</a></li>'
        )
    return (
        '<nav class="switcher" aria-label="Scenarios"><ul>'
        + "".join(links)
        + "</ul></nav>"
    )


def signal_label(signal: str) -> str:
    """'secret_pushed' -> 'Secret pushed', 'ci_config_changed' -> 'CI config changed'."""
    words = signal.split("_")
    words = [w.upper() if w in _ACRONYMS else w for w in words]
    text = " ".join(words)
    return text[:1].upper() + text[1:]


def anchor_for(login: str, index: int) -> str:
    return f"p-{login}" if _LOGIN.match(login) else f"p-{index}"


def level_badge(level: Level) -> str:
    return (
        f'<span class="badge badge-{level.value}">'
        f'<span class="badge-icon" aria-hidden="true">{_LEVEL_ICON[level]}</span>'
        f"{_LEVEL_LABEL[level]}</span>"
    )


def evidence(url: str, *, link: bool) -> str:
    """The evidence URL as text; as a link only when asked and only for https."""
    shown = _e(url.removeprefix("https://"))
    if link and url.startswith("https://"):
        return f'<a href="{_e(url)}" rel="noopener noreferrer">{shown}</a>'
    return f"<code>{shown}</code>"


def _stat(label: str, value: int, level: Level | None = None) -> str:
    icon = ""
    if level is not None:
        icon = f'<span class="badge-icon icon-{level.value}" aria-hidden="true">{_LEVEL_ICON[level]}</span>'
    return (
        f'<div class="tile"><div class="tile-label">{icon}{_e(label)}</div>'
        f'<div class="tile-value">{value}</div></div>'
    )


def _finding(f: Finding, *, link: bool) -> str:
    since = ""
    if f.since is not None:
        since = f'<span class="muted"> · since {fmt_date(f.since)}</span>'
    return (
        '<li class="finding">'
        '<div class="finding-head">'
        f'<span class="signal">{_e(signal_label(f.signal))}</span>'
        f'<span class="sev sev-{_e(f.severity.value)}">{_e(f.severity.value.capitalize())}'
        f" · {points(f)} pt</span>"
        f'<span class="muted">{fmt_date(f.date)}{since} · {_e(f.source)}</span>'
        "</div>"
        f'<p class="reason">{_e(f.reason)}</p>'
        f'<div class="evidence">Evidence: {evidence(f.evidence_url, link=link)}</div>'
        "</li>"
    )


FixControls = Callable[[Action, Identity], str]


def _person(
    ident: Identity, card: ScoreCard, anchor: str, now: datetime, *,
    link: bool, fix_controls: FixControls | None = None,
) -> str:
    days_in = (now - ident.joined_at).days
    parts = [
        f'<section class="person" id="{_e(anchor)}">',
        '<header class="person-head">',
        f"<h3>{_e(ident.name)}</h3>",
        f'<span class="muted">{_e(ident.team)} · {days_in} days in · score {card.points}</span>',
        level_badge(card.level),
        "</header>",
        '<ul class="findings">',
        *(_finding(f, link=link) for f in card.findings),
        "</ul>",
    ]
    if card.fixes:
        parts += [
            '<div class="fixes">',
            f"<h4>What would bring the score back to OK "
            f'<span class="muted">({card.points} {_ARROW} {card.points_after_fixes})</span></h4>',
            "<ol>",
            *(
                f"<li>{_e(a.description)}{fix_controls(a, ident) if fix_controls else ''}</li>"
                for a in card.fixes
            ),
            "</ol>",
            '<p class="muted small">Proposed only. Every fix needs a person to approve it.</p>',
            "</div>",
        ]
    parts.append("</section>")
    return "\n".join(parts)


def _how_scoring_works() -> str:
    pts = ", ".join(
        f"{s.value} {config.SEVERITY_POINTS[s]}" for s in sorted(
            config.SEVERITY_POINTS, key=lambda s: config.SEVERITY_POINTS[s]
        )
    )
    always = " and ".join(signal_label(s).lower() for s in sorted(config.ALWAYS_URGENT_SIGNALS))
    return (
        '<section class="about"><h2>How the score works</h2><ul>'
        f"<li>Only findings from the last {config.SCORE_WINDOW_DAYS} days count.</li>"
        f"<li>Points per finding by severity: {_e(pts)}.</li>"
        f"<li>OK below {config.REVIEW_MIN_POINTS} points, review from "
        f"{config.REVIEW_MIN_POINTS}, urgent from {config.URGENT_MIN_POINTS}.</li>"
        f"<li>Any {_e(always)} finding is urgent whatever the total.</li>"
        "<li>A score is a prompt to look at access, not a verdict about a person.</li>"
        "</ul></section>"
    )


SYNTHETIC_BANNER = (
    '<p class="banner">Synthetic demo data. Every person, team and repository '
    "on this page is made up; evidence links are shown as text only.</p>"
)
READ_ONLY_NOTE = (
    '<p class="note">A score is a prompt to look, not a verdict. This page is read-only:\n'
    "fixes are proposals that a person approves in the running app.</p>"
)


@dataclass(frozen=True)
class Page:
    """Everything about a dashboard page that is not the people and their scores.

    Fields ending in `_html` are inserted as-is, so they must be built here or
    in radar/live.py from constants and escaped values, never from raw data.
    """

    title: str
    subtitle: str
    csp: str = CSP
    stylesheets: Sequence[str] = ("style.css",)
    scripts: Sequence[str] = ()
    banner_html: str = ""
    note_html: str = READ_ONLY_NOTE
    controls_html: str = ""
    nav: Sequence[NavItem] = ()
    link_evidence: bool = False
    fix_controls: FixControls | None = None


def render_dashboard(
    org: Scenario,
    cards: Sequence[ScoreCard],
    now: datetime,
    *,
    synthetic: bool = True,
    link_evidence: bool = False,
    nav: Sequence[NavItem] = (),
) -> str:
    """The static page for one synthetic scenario."""
    title, summary = scenario_title(org.name)
    page = Page(
        title=title,
        subtitle=f"{title} · {summary}" if summary else title,
        banner_html=SYNTHETIC_BANNER if synthetic else "",
        nav=nav,
        link_evidence=link_evidence,
    )
    return render_page([p.identity for p in org.people], cards, now, page)


def render_page(
    identities: Sequence[Identity], cards: Sequence[ScoreCard], now: datetime, page: Page
) -> str:
    """Pure: people and their score cards -> one HTML page."""
    by_id = {c.identity_id: c for c in cards}
    people = sorted(
        (i for i in identities if i.id in by_id),
        key=lambda i: (_LEVEL_ORDER[by_id[i.id].level], -by_id[i.id].points, i.name),
    )
    anchors = {ident.id: anchor_for(ident.id, n) for n, ident in enumerate(people)}
    count = {lvl: sum(1 for c in cards if c.level is lvl) for lvl in Level}

    rows = []
    for ident in people:
        card = by_id[ident.id]
        signals = ", ".join(signal_label(s) for s in sorted({f.signal for f in card.findings}))
        name = _e(ident.name)
        if card.findings:
            name = f'<a href="#{_e(anchors[ident.id])}">{name}</a>'
        rows.append(
            "<tr>"
            f"<td>{name}</td><td>{_e(ident.team)}</td>"
            f'<td class="num">{(now - ident.joined_at).days}</td>'
            f'<td class="num">{card.points}</td>'
            f"<td>{level_badge(card.level)}</td>"
            f'<td class="muted">{_e(signals) or _DASH}</td>'
            "</tr>"
        )

    details = [
        _person(i, by_id[i.id], anchors[i.id], now,
                link=page.link_evidence, fix_controls=page.fix_controls)
        for i in people
        if by_id[i.id].findings
    ]
    links = "\n".join(f'<link rel="stylesheet" href="{_e(href)}">' for href in page.stylesheets)
    scripts = "".join(f'\n<script src="{_e(src)}" defer></script>' for src in page.scripts)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{page.csp}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Onboarding Radar · {_e(page.title)}</title>
{links}{scripts}
</head>
<body>
<main>
<header class="page-head">
<h1>Onboarding Radar</h1>
<p class="muted">Risky access and activity in the first 30 days of new hires · generated {fmt_date(now)}</p>
<p class="scenario">{_e(page.subtitle)}</p>
</header>
{_nav(page.nav)}
{page.banner_html}
{page.note_html}{page.controls_html}
<div class="tiles">
{_stat("New hires", len(people))}
{_stat("Urgent", count[Level.URGENT], Level.URGENT)}
{_stat("Review", count[Level.REVIEW], Level.REVIEW)}
{_stat("OK", count[Level.OK], Level.OK)}
</div>
<section>
<h2>Everyone</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Name</th><th>Team</th><th class="num">Days in</th><th class="num">Score</th><th>Level</th><th>Signals (last {config.SCORE_WINDOW_DAYS} days)</th></tr></thead>
<tbody>
{chr(10).join(rows)}
</tbody>
</table>
</div>
</section>
<section>
<h2>Findings</h2>
{chr(10).join(details)}
</section>
{_how_scoring_works()}
</main>
</body>
</html>
"""


def stylesheet() -> str:
    return resources.files("radar").joinpath("export.css").read_text(encoding="utf-8")


def page_name(scenario: str, first: bool) -> str:
    """The first scenario is index.html; the others are <name>.html."""
    return "index.html" if first else f"{scenario}.html"


def export_site(
    out_dir: Path, now: datetime, scenarios: Sequence[str] | None = None
) -> list[Path]:
    """Write one page per synthetic scenario plus style.css; returns the paths.

    Every page links to the others, so a reader can switch between scenarios.
    Default: every scenario in the registry, the demo org first.
    """
    names = list(scenarios) if scenarios is not None else list(SCENARIOS)
    if not names:
        raise ValueError("no scenarios to export")
    for name in names:
        if name not in SCENARIOS or not _SCENARIO_NAME.match(name):
            raise ValueError(f"unknown scenario {name!r}; export only takes synthetic scenarios")
    pages = {name: page_name(name, n == 0) for n, name in enumerate(names)}

    files: dict[Path, str] = {}
    for name in names:
        org = SCENARIOS[name](now)
        cards = analyze(org.identities, org.events, now=now)
        nav = [
            NavItem(pages[other], *scenario_title(other), current=other == name)
            for other in names
        ]
        files[out_dir / pages[name]] = render_dashboard(org, cards, now, synthetic=True, nav=nav)
    files[out_dir / "style.css"] = stylesheet()

    out_dir.mkdir(parents=True, exist_ok=True)
    for path, text in files.items():
        path.write_text(text, encoding="utf-8", newline="\n")
    return list(files)
