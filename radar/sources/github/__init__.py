"""GitHub source: reads one organization through the REST API.

What it reads, per non-archived repo in the org:
  collaborators (affiliation=all)     -> Grants for tracked people
  commits by each tracked login       -> PUSH events with changed files
  closed pull requests + reviews      -> PULL_REQUEST_MERGED with approval count
  repo event feed                     -> PublicEvent / MemberEvent by tracked people
  pending invitations                 -> COLLABORATOR_ADDED by tracked inviters
and org-wide secret-scanning alerts, attributed to whoever pushed the commit.

Limits, reported as warnings rather than hidden:
  - GitHub does not say when access was granted. Radar records the first time
    it saw each grant (`first_seen`, persisted by the caller), so early_admin
    and unused_admin only become precise after Radar has been running a while.
  - Secret scanning needs GitHub Advanced Security or a public repo; without it
    the source warns and secret_pushed cannot fire.
  - The repo event feed covers about the last 90 days.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Callable, Iterable, MutableMapping, Sequence

from radar.models import Event, Grant, Identity
from radar.roster import account_index
from radar.sources import SourceData
from radar.sources.github import normalize as n
from radar.sources.github.client import GitHubClient, NotAvailable, name, repo_path
from radar.sources.github.vocab import SOURCE


def _iso(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


class GitHubSource:
    name = SOURCE

    def __init__(
        self,
        org: str,
        client: GitHubClient,
        first_seen: MutableMapping[str, datetime],
    ) -> None:
        self.org = name(org)
        self.client = client
        self.first_seen = first_seen
        self.warnings: list[str] = []

    def _try(self, what: str, fetch: Callable[[], Iterable[Any]]) -> list[Any]:
        """Run a fetch; if the feature is unavailable, record a warning and go on."""
        try:
            return list(fetch())
        except NotAvailable as e:
            self.warnings.append(f"{what}: not available ({e.status})")
            return []

    def collect(self, people: Sequence[Identity], *, since: datetime, now: datetime) -> SourceData:
        self.warnings = []
        index = account_index(people, SOURCE)
        if not index:
            return SourceData({}, (), ("no one in the roster has a github account",))
        c = self.client
        org = self.org
        members = n.member_logins(c.paginate(f"/orgs/{org}/members"))
        repos = [
            r["full_name"]
            for r in c.paginate(f"/orgs/{org}/repos", {"type": "all"})
            if not r.get("archived")
        ]

        grants: dict[str, list[Grant]] = {}
        events: list[Event] = []
        for repo in repos:
            rp = repo_path(repo)
            collaborators = self._try(
                f"{repo} collaborators",
                lambda: c.paginate(f"/repos/{rp}/collaborators", {"affiliation": "all"}),
            )
            for pid, gs in n.collaborator_grants(repo, collaborators, index, self.first_seen, now).items():
                grants.setdefault(pid, []).extend(gs)
            events += self._commits(rp, repo, index, since, now)
            events += self._merges(rp, repo, index, since)
            for ev in self._try(f"{repo} events", lambda: c.paginate(f"/repos/{rp}/events")):
                e = n.repo_activity_event(repo, ev, index, members)
                if e:
                    events.append(e)
            for inv in self._try(f"{repo} invitations", lambda: c.paginate(f"/repos/{rp}/invitations")):
                e = n.invitation_event(repo, inv, index, members)
                if e:
                    events.append(e)
        events += self._secret_alerts(index, since)

        self._remember(grants, people)
        in_range = sorted((e for e in events if since <= e.timestamp <= now), key=lambda e: e.timestamp)
        return SourceData(
            grants={pid: tuple(gs) for pid, gs in grants.items()},
            events=_dedupe(in_range),
            warnings=tuple(self.warnings),
        )

    def _commits(self, rp: str, repo: str, index, since: datetime, now: datetime) -> list[Event]:
        out = []
        for login in sorted(index):
            listed = self._try(
                f"{repo} commits",
                lambda: self.client.paginate(
                    f"/repos/{rp}/commits", {"author": login, "since": _iso(since), "until": _iso(now)}
                ),
            )
            for item in listed:
                detail = self.client.get(f"/repos/{rp}/commits/{name(item['sha'])}")
                e = n.commit_event(repo, detail, index)
                if e:
                    out.append(e)
        return out

    def _merges(self, rp: str, repo: str, index, since: datetime) -> list[Event]:
        out = []
        pulls = self._try(
            f"{repo} pull requests",
            lambda: _until_older(
                self.client.paginate(
                    f"/repos/{rp}/pulls", {"state": "closed", "sort": "updated", "direction": "desc"}
                ),
                since,
            ),
        )
        for p in pulls:
            if not p.get("merged_at") or n.parse_time(p["merged_at"]) < since:
                continue
            number = int(p["number"])
            full = self.client.get(f"/repos/{rp}/pulls/{number}")
            if n.login_of(full.get("merged_by")) not in index:
                continue
            reviews = list(self.client.paginate(f"/repos/{rp}/pulls/{number}/reviews"))
            e = n.merge_event(repo, full, reviews, index)
            if e:
                out.append(e)
        return out

    def _secret_alerts(self, index, since: datetime) -> list[Event]:
        out = []
        alerts = self._try(
            "secret scanning", lambda: self.client.paginate(f"/orgs/{self.org}/secret-scanning/alerts")
        )
        for alert in alerts:
            if n.parse_time(alert["created_at"]) < since:
                continue
            repo = (alert.get("repository") or {}).get("full_name", "")
            rp = repo_path(repo)
            number = int(alert["number"])
            locations = self._try(
                f"{repo} secret alert locations",
                lambda: self.client.paginate(f"/repos/{rp}/secret-scanning/alerts/{number}/locations"),
            )
            sha = next(
                (
                    loc["details"]["commit_sha"]
                    for loc in locations
                    if loc.get("type") == "commit" and (loc.get("details") or {}).get("commit_sha")
                ),
                None,
            )
            pusher = None
            if sha:
                commit = self.client.get(f"/repos/{rp}/commits/{name(sha)}")
                pusher = n.login_of(commit.get("author"))
            e = n.secret_alert_event(alert, pusher, index)
            if e:
                out.append(e)
        return out

    def _remember(self, grants: dict[str, list[Grant]], people: Sequence[Identity]) -> None:
        """Record first-seen times for grants seen for the first time."""
        login_of = {p.id: p.accounts[SOURCE].lower() for p in people if SOURCE in p.accounts}
        for pid, gs in grants.items():
            for g in gs:
                self.first_seen.setdefault(n.grant_key(g.resource, login_of[pid], g.role), g.granted_at)


def _until_older(items: Iterable[dict], since: datetime) -> Iterable[dict]:
    """Stop a newest-first listing once items are older than `since`."""
    for item in items:
        if item.get("updated_at") and n.parse_time(item["updated_at"]) < since:
            return
        yield item


def _dedupe(events: Iterable[Event]) -> tuple[Event, ...]:
    seen: dict[str, Event] = {}
    for e in events:
        seen.setdefault(e.id, e)
    return tuple(seen.values())
