"""The live dashboard page, served by the local server (radar/server.py).

Same layout as the static export (radar/export.py), plus what only the running
app can do: approve a fix, and re-scan. It is never written to disk and never
exported: it may hold real people's data, so it exists only on 127.0.0.1.

Like the export it is pure (no I/O) and escapes every value from the data.
The only script is the static file live.js (no inline JS), so the CSP can
forbid everything else; it talks to the server with fetch on the same origin.
"""

from __future__ import annotations

from html import escape
from importlib import resources
from typing import TYPE_CHECKING, Callable

from radar.actions import action_id
from radar.export import Page, render_page
from radar.models import Action, Identity

if TYPE_CHECKING:  # server.py needs FastAPI; this module does not
    from radar.server import Snapshot

# Meta-tag CSP for the page; the server also sends it as a header, with
# frame-ancestors (which only works as a header).
CSP = (
    "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; form-action 'none'"
)
HEADER_CSP = CSP + "; frame-ancestors 'none'"

STYLESHEETS = ("/static/style.css", "/static/live.css")
SCRIPTS = ("/static/live.js",)
STATIC_FILES = {
    # served path -> (package file, content type)
    "/static/style.css": ("export.css", "text/css; charset=utf-8"),
    "/static/live.css": ("live.css", "text/css; charset=utf-8"),
    "/static/live.js": ("live.js", "text/javascript; charset=utf-8"),
}

Executable = Callable[[Action, Identity], bool]


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def static_file(path: str) -> tuple[str, str] | None:
    """(text, content type) for a served static path, or None."""
    entry = STATIC_FILES.get(path)
    if entry is None:
        return None
    name, ctype = entry
    return resources.files("radar").joinpath(name).read_text(encoding="utf-8"), ctype


def _banner(snapshot: "Snapshot") -> str:
    parts = []
    if snapshot.synthetic:
        parts.append(
            '<p class="banner">Synthetic demo data. Every person, team and repository '
            "on this page is made up.</p>"
        )
    if snapshot.warnings:
        items = "".join(f"<li>{_e(w)}</li>" for w in snapshot.warnings)
        parts.append(
            '<div class="warnings"><p>Some data could not be read, so some checks may be '
            f"incomplete:</p><ul>{items}</ul></div>"
        )
    return "\n".join(parts)


def _note(execute_enabled: bool) -> str:
    mode = (
        "Approvals are dry runs unless you tick “Really make changes”."
        if execute_enabled
        else "This server only does dry runs: approving never changes anything in the source."
    )
    return (
        '<p class="note">A score is a prompt to look, not a verdict. '
        f"Every approval is recorded with your name. {_e(mode)}</p>"
    )


def _controls(execute_enabled: bool) -> str:
    execute = ""
    if execute_enabled:
        execute = (
            '<label class="execute"><input type="checkbox" id="execute"> '
            "Really make changes (not a dry run)</label>"
        )
    return (
        '\n<div class="approve-bar">'
        '<label for="approver">Your name, recorded with every approval</label>'
        '<input id="approver" autocomplete="name" maxlength="64">'
        f"{execute}"
        '<button type="button" id="refresh">Re-scan now</button>'
        '<output id="refresh-status" aria-live="polite"></output>'
        "</div>"
    )


def _fix_controls(executable: Executable) -> Callable[[Action, Identity], str]:
    def render(action: Action, ident: Identity) -> str:
        how = (
            "Runs automatically once approved."
            if executable(action, ident)
            else "Manual step: approving records it; a person does it."
        )
        return (
            '<div class="fix-controls">'
            f'<button type="button" class="approve" data-action="{_e(action_id(action))}">'
            "Approve</button>"
            f'<span class="muted small">{_e(how)}</span>'
            '<output class="result" aria-live="polite"></output>'
            "</div>"
        )

    return render


def render_live(snapshot: "Snapshot", *, execute_enabled: bool, executable: Executable) -> str:
    page = Page(
        title="Live",
        subtitle=snapshot.label,
        csp=CSP,
        stylesheets=STYLESHEETS,
        scripts=SCRIPTS,
        banner_html=_banner(snapshot),
        note_html=_note(execute_enabled),
        controls_html=_controls(execute_enabled),
        link_evidence=not snapshot.synthetic,
        fix_controls=_fix_controls(executable),
    )
    return render_page(snapshot.identities, snapshot.cards, snapshot.now, page)


SIGNED_OUT = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<title>Onboarding Radar · Signed out</title>
<link rel="stylesheet" href="/static/style.css">
</head>
<body>
<main>
<header class="page-head"><h1>Onboarding Radar</h1></header>
<p class="note">This browser is not signed in, or the sign-in link was already used or
expired. To open the dashboard, run <code>python -m radar open</code> on this computer.</p>
</main>
</body>
</html>
"""
