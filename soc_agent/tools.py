"""Response tools and the severity playbook.

The AI agent's only job is to judge an event (severity, MITRE technique,
reason). It never chooses which actions run. That choice is made here, by a
fixed playbook written in plain Python:

    Low       -> log_event
    Medium    -> open_incident
    High      -> open_incident + escalate_to_manager
    Critical  -> open_incident + escalate_to_manager

Every action is recorded in memory (for the end-of-shift report) and,
optionally, appended to a JSON Lines audit log on disk.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Callable, Optional

from pydantic import AwareDatetime, BaseModel, ConfigDict

from soc_agent.models import (
    AttackOutcome,
    DecisionSource,
    SecurityEvent,
    Severity,
    TriageDecision,
)


class ActionType(str, Enum):
    """The only actions the pipeline can ever take."""

    LOG_EVENT = "log_event"
    OPEN_INCIDENT = "open_incident"
    ESCALATE_TO_MANAGER = "escalate_to_manager"


# The playbook: which actions run for each severity. Kept as data rather than
# if/else logic so it is easy to read, test, and change in one place.
PLAYBOOK: dict[Severity, tuple[ActionType, ...]] = {
    Severity.LOW: (ActionType.LOG_EVENT,),
    Severity.MEDIUM: (ActionType.OPEN_INCIDENT,),
    Severity.HIGH: (ActionType.OPEN_INCIDENT, ActionType.ESCALATE_TO_MANAGER),
    Severity.CRITICAL: (ActionType.OPEN_INCIDENT, ActionType.ESCALATE_TO_MANAGER),
}

# Escalation is reserved for High and above. The escalate tool enforces this
# itself too, so a bug elsewhere can't page a manager over a Low event.
MIN_ESCALATION_SEVERITY = Severity.HIGH


class PolicyViolation(Exception):
    """Raised when a tool is asked to do something the policy forbids."""


# ---------------------------------------------------------------------------
# Records produced by the tools
# ---------------------------------------------------------------------------

class _Record(BaseModel):
    model_config = ConfigDict(frozen=True)


class LoggedEvent(_Record):
    event_id: str
    severity: Severity
    attack_outcome: Optional[AttackOutcome]
    summary: str
    logged_at: AwareDatetime


class Incident(_Record):
    incident_id: str
    event_id: str
    severity: Severity
    attack_outcome: Optional[AttackOutcome]
    mitre_technique: Optional[str]
    host: str
    source_ip: str
    summary: str
    reason: str
    decision_source: DecisionSource
    opened_at: AwareDatetime
    status: str = "open"


class Escalation(_Record):
    escalation_id: str
    incident_id: str
    severity: Severity
    notified: str
    escalated_at: AwareDatetime


class PlaybookResult(_Record):
    """What happened for one event, returned to the consumer for display."""

    event_id: str
    severity: Severity
    actions: tuple[ActionType, ...]
    incident_id: Optional[str] = None
    escalation_id: Optional[str] = None
    duplicate: bool = False


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _summarize(event: SecurityEvent) -> str:
    who = f" (user {event.user})" if event.user else ""
    return f"{event.event_type.value} on {event.host} from {event.source_ip}{who}"


# ---------------------------------------------------------------------------
# The response desk: owns the tools and everything they record
# ---------------------------------------------------------------------------

class ResponseDesk:
    """Runs response actions and keeps the shift's records.

    Args:
        audit_path: JSON Lines file to append every action to. None keeps
            records in memory only (handy for tests).
        clock: Function returning the current time. Injected so tests can
            use a fixed time instead of the real clock.
        first_incident_number: Starting number for incident IDs (INC-1001).
        on_call: Who escalations are sent to.
    """

    def __init__(
        self,
        audit_path: Optional[Path] = None,
        clock: Callable[[], datetime] = _utc_now,
        first_incident_number: int = 1001,
        on_call: str = "SOC Manager (on-call)",
    ) -> None:
        self.audit_path = Path(audit_path) if audit_path else None
        self._clock = clock
        self._next_incident = first_incident_number
        self._next_escalation = 1
        self.on_call = on_call

        self.logged_events: list[LoggedEvent] = []
        self.incidents: dict[str, Incident] = {}
        self.escalations: list[Escalation] = []
        self._handled_event_ids: set[str] = set()

        if self.audit_path:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)

    # -- the three tools ----------------------------------------------------

    def log_event(self, event: SecurityEvent, decision: TriageDecision) -> LoggedEvent:
        """Record a low-severity event for later review. No incident is opened."""
        record = LoggedEvent(
            event_id=event.event_id,
            severity=decision.severity,
            attack_outcome=decision.attack_outcome,
            summary=_summarize(event),
            logged_at=self._clock(),
        )
        self.logged_events.append(record)
        self._audit(ActionType.LOG_EVENT, record)
        return record

    def open_incident(self, event: SecurityEvent, decision: TriageDecision) -> Incident:
        """Open a numbered incident ticket (INC-1001, INC-1002, ...) for an event."""
        incident = Incident(
            incident_id=f"INC-{self._next_incident}",
            event_id=event.event_id,
            severity=decision.severity,
            attack_outcome=decision.attack_outcome,
            mitre_technique=decision.mitre_technique,
            host=event.host,
            source_ip=str(event.source_ip),
            summary=_summarize(event),
            reason=decision.reason,
            decision_source=decision.source,
            opened_at=self._clock(),
        )
        self._next_incident += 1
        self.incidents[incident.incident_id] = incident
        self._audit(ActionType.OPEN_INCIDENT, incident)
        return incident

    def escalate_to_manager(self, incident_id: str) -> Escalation:
        """Escalate an existing High or Critical incident to the on-call manager."""
        incident = self.incidents.get(incident_id)
        if incident is None:
            raise PolicyViolation(f"Cannot escalate unknown incident {incident_id!r}")
        if incident.severity.rank < MIN_ESCALATION_SEVERITY.rank:
            raise PolicyViolation(
                f"{incident_id} is {incident.severity.value}; escalation requires "
                f"{MIN_ESCALATION_SEVERITY.value} or above"
            )
        escalation = Escalation(
            escalation_id=f"ESC-{self._next_escalation:04d}",
            incident_id=incident_id,
            severity=incident.severity,
            notified=self.on_call,
            escalated_at=self._clock(),
        )
        self._next_escalation += 1
        self.escalations.append(escalation)
        self._audit(ActionType.ESCALATE_TO_MANAGER, escalation)
        return escalation

    def has_handled(self, event_id: str) -> bool:
        """True if this event was already triaged and acted on during this shift."""
        return event_id in self._handled_event_ids

    # -- the playbook -------------------------------------------------------

    def respond(self, event: SecurityEvent, decision: TriageDecision) -> PlaybookResult:
        """Run the playbook actions for a decision's severity, exactly once per event."""
        # Kafka can deliver the same message more than once (for example after
        # a consumer restart). Skipping repeats keeps one event = one incident.
        if event.event_id in self._handled_event_ids:
            return PlaybookResult(
                event_id=event.event_id, severity=decision.severity, actions=(), duplicate=True
            )

        actions = PLAYBOOK[decision.severity]
        incident_id: Optional[str] = None
        escalation_id: Optional[str] = None

        for action in actions:
            if action is ActionType.LOG_EVENT:
                self.log_event(event, decision)
            elif action is ActionType.OPEN_INCIDENT:
                incident_id = self.open_incident(event, decision).incident_id
            elif action is ActionType.ESCALATE_TO_MANAGER:
                if incident_id is None:
                    raise PolicyViolation("Playbook tried to escalate before opening an incident")
                escalation_id = self.escalate_to_manager(incident_id).escalation_id

        self._handled_event_ids.add(event.event_id)
        return PlaybookResult(
            event_id=event.event_id,
            severity=decision.severity,
            actions=actions,
            incident_id=incident_id,
            escalation_id=escalation_id,
        )

    # -- audit trail --------------------------------------------------------

    def _audit(self, action: ActionType, record: BaseModel) -> None:
        if not self.audit_path:
            return
        line = {"action": action.value, **record.model_dump(mode="json")}
        with self.audit_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")
