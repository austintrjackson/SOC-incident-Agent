import pytest
from pydantic import ValidationError

from soc_agent.models import AttackOutcome, SecurityEvent, Severity, TriageDecision
from tests.conftest import FIXED_START, make_event


def test_messy_but_correct_decision_is_cleaned_up():
    d = TriageDecision(severity=" high ", mitre_technique="t1110", reason="Brute force",
                       attack_outcome="Success")
    assert d.severity is Severity.HIGH
    assert d.mitre_technique == "T1110"
    assert d.attack_outcome is AttackOutcome.SUCCEEDED


@pytest.mark.parametrize("field, value", [
    ("severity", "Super Bad"),
    ("mitre_technique", "banana"),
    ("reason", ""),
    ("attack_outcome", "maybe"),
])
def test_invalid_decision_fields_are_rejected(field, value):
    fields = {"severity": "Low", "reason": "ok", field: value}
    with pytest.raises(ValidationError):
        TriageDecision(**fields)


def test_none_like_technique_means_no_technique():
    assert TriageDecision(severity="Low", reason="ok", mitre_technique="N/A").mitre_technique is None


def test_events_are_frozen():
    event = make_event()
    with pytest.raises(ValidationError):
        event.host = "changed"


@pytest.mark.parametrize("override", [
    {"source_ip": "999.1.1.1"},
    {"timestamp": FIXED_START.replace(tzinfo=None)},   # no timezone
    {"unexpected_field": "x"},
])
def test_invalid_events_are_rejected(override):
    fields = dict(event_id="EVT-1", timestamp=FIXED_START, source_ip="10.0.0.5", host="h",
                  event_type="port_scan", raw_message="scan")
    with pytest.raises(ValidationError):
        SecurityEvent(**{**fields, **override})


def test_severity_rank_orders_levels():
    assert [s.rank for s in Severity] == [1, 2, 3, 4]
