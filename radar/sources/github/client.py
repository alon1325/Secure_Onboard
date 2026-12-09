"""GitHub REST client: the only module in the GitHub source that does I/O.

Standard library only (urllib). The transport is injectable, so tests run
against recorded-style fake responses and never touch the network.

Safety
- The token is a `Secret`; it is revealed only into the Authorization header
  and never appears in errors, logs or repr().
- Every org/repo/user name is checked against GitHub's character set before it
  goes into a URL path.
- Pagination follows `Link: rel="next"` only if it stays on the API host, so a
  hostile or broken header cannot send the token elsewhere.
- HTTP redirects are followed only to https on the same host: urllib copies
  every header, Authorization included, to the redirect target. Any redirect
  that is not followed is an error, never a success.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Mapping

from radar.credentials import Secret

API = "https://api.github.com"
API_VERSION = "2022-11-28"
TIMEOUT_SECONDS = 30
_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})$")
_LINK_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""


Transport = Callable[[str, str, Mapping[str, str], "bytes | None"], HttpResponse]


class GitHubError(Exception):
    def __init__(self, status: int, path: str, message: str) -> None:
        super().__init__(f"GitHub {status} on {path}: {message}")
        self.status = status
        self.path = path


class SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only if it stays on https and on the same host.

    urllib's default handler copies all request headers to the new URL, so a
    redirect to another host would carry the token there.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        target = urllib.parse.urljoin(req.full_url, newurl)
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(target)
        if new.scheme != "https" or new.netloc != old.netloc:
            raise GitHubError(code, "redirect", "redirect off the API host; refusing")
        return super().redirect_request(req, fp, code, msg, headers, target)


_OPENER = urllib.request.build_opener(SameHostRedirects)


def urllib_transport(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None
) -> HttpResponse:
    req = urllib.request.Request(url, data=body, method=method, headers=dict(headers))
    try:
        with _OPENER.open(req, timeout=TIMEOUT_SECONDS) as resp:  # noqa: S310 (https only, checked)
            return HttpResponse(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as e:
        return HttpResponse(e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, e.read() or b"")


class NotAvailable(GitHubError):
    """404/403 for a feature that is off or not visible to this token."""


class RateLimited(GitHubError):
    def __init__(self, path: str, reset: str | None) -> None:
        super().__init__(403, path, f"rate limit exhausted (resets at epoch {reset or '?'})")
        self.reset = reset


def name(value: str) -> str:
    """Validate one path segment (org, repo, user). Raises ValueError if unsafe."""
    if not isinstance(value, str) or not _NAME.match(value) or value in {".", ".."}:
        raise ValueError(f"invalid GitHub name: {value!r}")
    return value


def repo_path(full_name: str) -> str:
    owner, _, repo = full_name.partition("/")
    return f"{name(owner)}/{name(repo)}"


class GitHubClient:
    def __init__(self, token: Secret, transport: Transport = urllib_transport, api: str = API) -> None:
        if not api.startswith("https://"):
            raise ValueError("GitHub API must be https")
        self._token = token
        self._transport = transport
        self._api = api.rstrip("/")
        self._host = urllib.parse.urlsplit(self._api).netloc
        self.requests = 0

    def __repr__(self) -> str:
        return f"GitHubClient(api={self._api!r})"

    def _headers(self) -> dict[str, str]:
        return {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "onboarding-radar",
            "Authorization": f"Bearer {self._token.reveal()}",
        }

    def _url(self, path: str, params: Mapping[str, Any] | None) -> str:
        if not path.startswith("/"):
            raise ValueError("path must start with /")
        query = urllib.parse.urlencode({k: v for k, v in (params or {}).items() if v is not None})
        return f"{self._api}{path}" + (f"?{query}" if query else "")

    def _send(self, method: str, url: str, path: str, payload: Any = None) -> HttpResponse:
        body = json.dumps(payload).encode() if payload is not None else None
        headers = self._headers()
        if body is not None:
            headers["Content-Type"] = "application/json"
        self.requests += 1
        resp = self._transport(method, url, headers, body)
        if resp.status < 300:
            return resp
        if resp.status < 400:
            # A redirect that was not followed (e.g. 307 on a PUT/DELETE): the
            # request did not happen, so it must not look like a success.
            raise GitHubError(resp.status, path, "unexpected redirect; request not completed")
        message = _error_message(resp.body)
        if resp.status in (403, 429) and resp.headers.get("x-ratelimit-remaining") == "0":
            raise RateLimited(path, resp.headers.get("x-ratelimit-reset"))
        if resp.status in (403, 404):
            raise NotAvailable(resp.status, path, message)
        raise GitHubError(resp.status, path, message)

    # --- reads -------------------------------------------------------------------

    def get(self, path: str, params: Mapping[str, Any] | None = None) -> Any:
        resp = self._send("GET", self._url(path, params), path)
        return json.loads(resp.body or b"null")

    def paginate(self, path: str, params: Mapping[str, Any] | None = None) -> Iterator[Any]:
        """Yield items across pages. Handles list bodies and {"<key>": [...]} bodies."""
        url: str | None = self._url(path, {"per_page": 100, **(params or {})})
        while url:
            resp = self._send("GET", url, path)
            data = json.loads(resp.body or b"[]")
            items = data if isinstance(data, list) else next(
                (v for v in data.values() if isinstance(v, list)), []
            )
            yield from items
            url = self._next_link(resp.headers.get("link", ""))

    def _next_link(self, header: str) -> str | None:
        m = _LINK_NEXT.search(header or "")
        if not m:
            return None
        nxt = m.group(1)
        parts = urllib.parse.urlsplit(nxt)
        if parts.scheme != "https" or parts.netloc != self._host:
            raise GitHubError(0, "pagination", "next-page link points off the API host; refusing")
        return nxt

    # --- writes (used only by the approve flow, never by detection) ----------------

    def put(self, path: str, payload: Any) -> Any:
        resp = self._send("PUT", self._url(path, None), path, payload)
        return json.loads(resp.body or b"null")

    def patch(self, path: str, payload: Any) -> Any:
        resp = self._send("PATCH", self._url(path, None), path, payload)
        return json.loads(resp.body or b"null")

    def delete(self, path: str) -> None:
        self._send("DELETE", self._url(path, None), path)


def _error_message(body: bytes) -> str:
    try:
        msg = json.loads(body).get("message", "")
    except (ValueError, AttributeError):
        msg = ""
    return str(msg)[:200] or "request failed"
