import json

import pytest

from soc_agent.models import TriageDecision
from soc_agent.tools import ActionType, PolicyViolation, ResponseDesk
from tests.conftest import FIXED_START, make_event


def decision(severity: str) -> TriageDecision:
    return TriageDecision(severity=severity, reason="test")


@pytest.mark.parametrize("severity, actions", [
    ("Low", [ActionType.LOG_EVENT]),
    ("Medium", [ActionType.OPEN_INCIDENT]),
    ("High", [ActionType.OPEN_INCIDENT, ActionType.ESCALATE_TO_MANAGER]),
    ("Critical", [ActionType.OPEN_INCIDENT, ActionType.ESCALATE_TO_MANAGER]),
])
def test_playbook_actions_follow_severity(severity, actions):
    result = ResponseDesk().respond(make_event(), decision(severity))
    assert list(result.actions) == actions


def test_incident_and_escalation_ids_increment():
    desk = ResponseDesk()
    first = desk.respond(make_event(event_id="EVT-1"), decision("Medium"))
    second = desk.respond(make_event(event_id="EVT-2"), decision("Critical"))
    assert (first.incident_id, second.incident_id) == ("INC-1001", "INC-1002")
    assert second.escalation_id == "ESC-0001"


def test_duplicate_event_is_handled_only_once():
    desk = ResponseDesk()
    desk.respond(make_event(), decision("Critical"))
    repeat = desk.respond(make_event(), decision("Critical"))
    assert repeat.duplicate and repeat.actions == ()
    assert len(desk.incidents) == 1 and len(desk.escalations) == 1


def test_escalating_a_medium_incident_is_blocked():
    desk = ResponseDesk()
    result = desk.respond(make_event(), decision("Medium"))
    with pytest.raises(PolicyViolation):
        desk.escalate_to_manager(result.incident_id)


def test_escalating_an_unknown_incident_is_blocked():
    with pytest.raises(PolicyViolation):
        ResponseDesk().escalate_to_manager("INC-9999")


def test_every_action_is_written_to_the_audit_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    desk = ResponseDesk(audit_path=path, clock=lambda: FIXED_START)
    desk.respond(make_event(event_id="EVT-1"), decision("Low"))
    desk.respond(make_event(event_id="EVT-2"), decision("High"))
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    assert [line["action"] for line in lines] == ["log_event", "open_incident", "escalate_to_manager"]
    assert lines[1]["incident_id"] == "INC-1001"
