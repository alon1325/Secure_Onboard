from radar.models import EventKind, Severity
from radar.signals import external_access_granted
from tests.helpers import NOW, event, identity

INVITE = EventKind.COLLABORATOR_INVITED


def test_fires_when_external_user_invited():
    e = event(INVITE, invitee="contractor-x", external=True, permission="write")
    [f] = external_access_granted.detect(identity(), [e], [], now=NOW)
    assert f.signal == "external_access_granted"
    assert f.severity is Severity.HIGH
    assert "contractor-x" in f.reason


def test_silent_when_internal_colleague_invited():
    e = event(INVITE, invitee="u2", external=False, permission="write")
    assert external_access_granted.detect(identity(), [e], [], now=NOW) == []
