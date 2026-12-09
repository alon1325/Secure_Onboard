from radar.models import Severity
from radar.sources.github.vocab import GitHubEvent
from radar.signals.github import secret_pushed
from tests.helpers import NOW, event, identity

ALERT = GitHubEvent.SECRET_SCANNING_ALERT


def test_fires_on_secret_alert_for_own_push():
    me = identity()
    e = event(ALERT, age_days=17, secret_type="AWS access key", resolution=None)
    [f] = secret_pushed.detect(me, [e], [], now=NOW)
    assert f.signal == "secret_pushed"
    assert f.severity is Severity.HIGH
    assert f.date == e.timestamp
    assert f.evidence_url == e.url
    assert f.source == "github"
    assert "AWS access key" in f.reason


def test_silent_when_alert_was_a_false_positive():
    e = event(ALERT, secret_type="AWS access key", resolution="false_positive")
    assert secret_pushed.detect(identity(), [e], [], now=NOW) == []


def test_silent_when_someone_else_pushed_the_secret():
    e = event(ALERT, actor_id="u2", secret_type="AWS access key")
    assert secret_pushed.detect(identity(), [e], [], now=NOW) == []
