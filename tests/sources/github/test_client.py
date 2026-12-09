import pytest

from radar.credentials import Secret
from radar.sources.github.client import (
    GitHubClient,
    GitHubError,
    NotAvailable,
    RateLimited,
    name,
    repo_path,
)
from tests.sources.github.fake import FakeGitHub, Pages, Status

TOKEN = "test-token-value-123"


def client(routes) -> tuple[GitHubClient, FakeGitHub]:
    fake = FakeGitHub(routes)
    return GitHubClient(Secret(TOKEN), transport=fake), fake


def test_sends_auth_and_api_version_headers():
    c, fake = client({"/orgs/acme": {"login": "acme"}})
    assert c.get("/orgs/acme") == {"login": "acme"}
    headers = fake.calls[0].headers
    assert headers["Authorization"] == f"Bearer {TOKEN}"
    assert headers["X-GitHub-Api-Version"]
    assert headers["Accept"] == "application/vnd.github+json"


def test_paginate_follows_next_links_on_the_api_host():
    c, fake = client({"/orgs/acme/repos": Pages([[{"n": 1}, {"n": 2}], [{"n": 3}]])})
    assert [r["n"] for r in c.paginate("/orgs/acme/repos")] == [1, 2, 3]
    assert len(fake.calls) == 2
    assert fake.calls[0].query["per_page"] == "100"


def test_paginate_handles_wrapped_lists():
    c, _ = client({"/x": {"total_count": 2, "items": [1, 2]}})
    assert list(c.paginate("/x")) == [1, 2]


def test_refuses_next_link_to_another_host():
    evil = "https://evil.example/steal?page=2"
    c, fake = client({"/orgs/acme/repos": Pages([[1], [2]], next_link=evil)})
    with pytest.raises(GitHubError, match="off the API host"):
        list(c.paginate("/orgs/acme/repos"))
    assert all(call.path == "/orgs/acme/repos" for call in fake.calls)


def test_not_found_and_forbidden_are_not_available():
    c, _ = client({"/forbidden": Status(403, {"message": "Advanced Security must be enabled"})})
    with pytest.raises(NotAvailable):
        c.get("/missing")
    with pytest.raises(NotAvailable, match="Advanced Security"):
        c.get("/forbidden")


def test_rate_limit_is_its_own_error():
    c, _ = client(
        {"/x": Status(403, {"message": "API rate limit exceeded"},
                      {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1700000000"})}
    )
    with pytest.raises(RateLimited, match="1700000000"):
        c.get("/x")


def test_server_errors_raise_github_error():
    c, _ = client({"/x": Status(502, {"message": "Bad gateway"})})
    with pytest.raises(GitHubError) as err:
        c.get("/x")
    assert err.value.status == 502


def test_token_never_appears_in_errors_or_repr():
    c, _ = client({"/x": Status(401, {"message": "Bad credentials"})})
    with pytest.raises(GitHubError) as err:
        c.get("/x")
    assert TOKEN not in str(err.value)
    assert TOKEN not in repr(c)


@pytest.mark.parametrize("bad", ["", "..", "a/b", "../etc", "x?y=1", "a b", "-lead", "x" * 101])
def test_name_rejects_unsafe_path_segments(bad):
    with pytest.raises(ValueError):
        name(bad)


def test_name_and_repo_path_accept_normal_names():
    assert name("acme-demo") == "acme-demo"
    assert name("my.repo_2") == "my.repo_2"
    assert repo_path("acme/payments-api") == "acme/payments-api"
    with pytest.raises(ValueError):
        repo_path("acme/../../user")


def test_api_must_be_https():
    with pytest.raises(ValueError):
        GitHubClient(Secret(TOKEN), api="http://api.github.com")


def test_writes_send_json_body():
    c, fake = client({"PUT /repos/acme/api/collaborators/dana": Status(204)})
    c.put("/repos/acme/api/collaborators/dana", {"permission": "push"})
    assert fake.calls[0].method == "PUT"
    assert fake.calls[0].body == {"permission": "push"}
