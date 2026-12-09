import io
import pickle
from datetime import datetime, timezone

import pytest

from radar.credentials import MissingSecret, Secret, get_secret, parse_dotenv
from radar.roster import RosterError, account_index, load_roster, parse_roster
from radar.state import load_first_seen, save_first_seen

# --- roster ---------------------------------------------------------------------


def rows(*lines):
    import csv

    return csv.DictReader(io.StringIO("\n".join(lines)))


def test_parse_roster_with_accounts_per_source():
    [p] = parse_roster(rows("id,name,team,joined,github,aws", "dana,Dana Levi,payments,2026-11-19,dana-l,"))
    assert p.id == "dana" and p.team == "payments"
    assert p.joined_at == datetime(2026, 11, 19, tzinfo=timezone.utc)
    assert p.accounts == {"github": "dana-l"}  # empty aws column is not an account


@pytest.mark.parametrize(
    "line, error",
    [
        ("dana,,payments,2026-11-19,x", "missing name"),
        ("dana,Dana,payments,19/11/2026,x", "YYYY-MM-DD"),
        ("../etc,Dana,payments,2026-11-19,x", "invalid id"),
        ("dana,Dana,payments,2026-11-19,bad login!", "invalid github"),
    ],
)
def test_parse_roster_rejects_bad_rows(line, error):
    with pytest.raises(RosterError, match=error):
        parse_roster(rows("id,name,team,joined,github", line))


def test_parse_roster_rejects_duplicates():
    with pytest.raises(RosterError, match="duplicate"):
        parse_roster(rows("id,name,team,joined", "a,A,t,2026-01-01", "a,B,t,2026-01-02"))


def test_account_index_is_case_insensitive(tmp_path):
    path = tmp_path / "roster.csv"
    path.write_text("id,name,team,joined,github\ndana,Dana,p,2026-11-19,Dana-L\n", encoding="utf-8")
    assert account_index(load_roster(path), "github") == {"dana-l": "dana"}


def test_example_roster_parses():
    from pathlib import Path

    people = load_roster(Path(__file__).parent.parent / "examples" / "roster.example.csv")
    assert people and all("github" in p.accounts for p in people)


# --- credentials ------------------------------------------------------------------


def test_secret_hides_its_value_everywhere():
    s = Secret("super-secret-value")
    for text in (str(s), repr(s), f"{s}", f"{s!r}", "%s" % s, str([s]), str({"t": s})):
        assert "super-secret-value" not in text
    assert s.reveal() == "super-secret-value"
    with pytest.raises(TypeError):
        pickle.dumps(s)


def test_parse_dotenv():
    text = "# comment\nGITHUB_TOKEN='abc'\nexport OTHER=\"x y\"\nBROKEN\n\nEMPTY=\n"
    assert parse_dotenv(text) == {"GITHUB_TOKEN": "abc", "OTHER": "x y", "EMPTY": ""}


def test_get_secret_prefers_environment_then_dotenv(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("RADAR_TEST_TOKEN=from-file\n", encoding="utf-8")
    monkeypatch.delenv("RADAR_TEST_TOKEN", raising=False)
    assert get_secret("RADAR_TEST_TOKEN", env).reveal() == "from-file"
    monkeypatch.setenv("RADAR_TEST_TOKEN", "from-env")
    assert get_secret("RADAR_TEST_TOKEN", env).reveal() == "from-env"


def test_missing_secret_names_the_variable_only(tmp_path, monkeypatch):
    monkeypatch.delenv("RADAR_TEST_TOKEN", raising=False)
    with pytest.raises(MissingSecret, match="RADAR_TEST_TOKEN"):
        get_secret("RADAR_TEST_TOKEN", tmp_path / "nope.env")


# --- state ------------------------------------------------------------------------


def test_first_seen_round_trip(tmp_path):
    path = tmp_path / ".radar" / "first-seen.json"
    assert load_first_seen(path) == {}
    data = {"github:acme/api:dana-l:admin": datetime(2026, 5, 1, tzinfo=timezone.utc)}
    save_first_seen(path, data)
    assert load_first_seen(path) == data
