"""A fake GitHub API for tests: routes by path, records every request.

Payloads are synthetic but shaped like GitHub REST responses. Unknown paths
return 404, like GitHub does for features that are off.
"""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from radar.sources.github.client import HttpResponse

Route = Any  # body | Callable[[dict], body] | Status | Pages


@dataclass
class Status:
    code: int
    body: Any = None
    headers: dict = field(default_factory=dict)


@dataclass
class Pages:
    """A paginated list; `next_link` overrides the URL of the next page."""

    pages: list[list]
    next_link: str | None = None


@dataclass
class Call:
    method: str
    path: str
    query: dict[str, str]
    headers: Mapping[str, str]
    body: Any


class FakeGitHub:
    def __init__(self, routes: dict[str, Route], host: str = "api.github.com") -> None:
        self.routes = routes
        self.host = host
        self.calls: list[Call] = []

    def __call__(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> HttpResponse:
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query))
        self.calls.append(
            Call(method, parts.path, query, dict(headers), json.loads(body) if body else None)
        )
        route = self.routes.get(f"{method} {parts.path}", self.routes.get(parts.path))
        if route is None:
            return HttpResponse(404, {}, b'{"message": "Not Found"}')
        if callable(route) and not isinstance(route, (Status, Pages)):
            route = route(query)
        if isinstance(route, Status):
            return HttpResponse(route.code, route.headers, json.dumps(route.body).encode())
        if isinstance(route, Pages):
            page = int(query.get("page", "1"))
            headers = {}
            if page < len(route.pages):
                nxt = route.next_link or (
                    f"https://{self.host}{parts.path}?"
                    + urllib.parse.urlencode({**query, "page": page + 1})
                )
                headers["link"] = f'<{nxt}>; rel="next"'
            return HttpResponse(200, headers, json.dumps(route.pages[page - 1]).encode())
        return HttpResponse(200, {}, json.dumps(route).encode())

    def paths(self, method: str = "GET") -> list[str]:
        return [c.path for c in self.calls if c.method == method]
