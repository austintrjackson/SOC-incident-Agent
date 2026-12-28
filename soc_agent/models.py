"""Data contracts for the SOC triage pipeline.

Every component in the pipeline either produces or consumes one of these
models. Validating at the boundaries means bad data is rejected the moment
it appears, instead of causing confusing failures several steps later.

    SecurityEvent  - one alert from the event stream (producer -> consumer)
    TriageDecision - the verdict for one event (agent or fallback -> tools)
"""

from __future__ import annotations

from enum import Enum
from ipaddress import IPv4Address, IPv6Address
from typing import Optional, Union

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator


class Severity(str, Enum):
    """Triage severity levels, lowest to highest."""

    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @property
    def rank(self) -> int:
        """Numeric order (Low=1 ... Critical=4) for sorting and comparisons."""
        return list(Severity).index(self) + 1


class EventType(str, Enum):
    """Kinds of security events the simulated sensors can report."""

    FAILED_LOGIN_BURST = "failed_login_burst"
    PORT_SCAN = "port_scan"
    MALWARE_DETECTION = "malware_detection"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    IMPOSSIBLE_TRAVEL = "impossible_travel"
    SUSPICIOUS_POWERSHELL = "suspicious_powershell"


class AttackOutcome(str, Enum):
    """Whether the activity in an event succeeded. Drives the severity rubric."""

    ROUTINE = "routine"      # normal activity or reconnaissance; nothing gained
    FAILED = "failed"        # an attack was attempted but failed or was blocked
    SUCCEEDED = "succeeded"  # the attack worked
    UNKNOWN = "unknown"      # the message doesn't say either way


class DecisionSource(str, Enum):
    """Who produced a decision, so reports can show how often the model was overruled."""

    AGENT = "agent"
    FALLBACK = "fallback"


class SecurityEvent(BaseModel):
    """A single security alert as it travels through the pipeline."""

    # frozen: an event can't be changed after creation, so no component can
    # quietly alter the evidence. extra="forbid": unknown fields are an error.
    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(min_length=1, max_length=32, description="e.g. EVT-0001")
    timestamp: AwareDatetime = Field(description="When the event occurred (timezone required)")
    source_ip: Union[IPv4Address, IPv6Address]
    host: str = Field(min_length=1, max_length=64)
    user: Optional[str] = Field(default=None, max_length=64)
    event_type: EventType
    raw_message: str = Field(min_length=1, max_length=2000)


class TriageDecision(BaseModel):
    """A validated verdict for one event. Tools only ever receive this, never raw model text."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    severity: Severity
    mitre_technique: Optional[str] = Field(
        default=None,
        pattern=r"^T\d{4}(\.\d{3})?$",
        description="MITRE ATT&CK technique ID such as T1110 or T1059.001",
    )
    reason: str = Field(min_length=1, max_length=500)
    attack_outcome: Optional[AttackOutcome] = None
    source: DecisionSource = DecisionSource.AGENT

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: object) -> object:
        # Models often answer "high" or " HIGH ". Normalize the casing so a
        # correct answer isn't rejected over formatting, while words that
        # aren't severities (like "Super Bad") still fail.
        if isinstance(value, str):
            return value.strip().capitalize()
        return value

    @field_validator("mitre_technique", mode="before")
    @classmethod
    def _normalize_technique(cls, value: object) -> object:
        # Treat "none", "N/A" and blanks as "no technique" rather than an error,
        # then uppercase so "t1110" becomes "T1110" before the pattern check.
        if isinstance(value, str):
            cleaned = value.strip().upper()
            if cleaned in {"", "NONE", "N/A", "NA", "NULL", "UNKNOWN"}:
                return None
            return cleaned
        return value

    @field_validator("attack_outcome", mode="before")
    @classmethod
    def _normalize_outcome(cls, value: object) -> object:
        # Map the many ways a model might say it ("success", "blocked", "benign")
        # onto the four allowed outcomes. Anything else still fails validation.
        if isinstance(value, str):
            word = value.strip().lower()
            if word in {"", "none", "n/a", "na", "null"}:
                return None
            synonyms = {
                "succeeded": {"succeeded", "success", "successful", "compromised", "succeed"},
                "failed": {"failed", "fail", "failure", "blocked", "denied", "unsuccessful",
                           "prevented", "quarantined", "attempted"},
                "routine": {"routine", "benign", "normal", "harmless", "reconnaissance", "recon"},
                "unknown": {"unknown", "unclear", "undetermined"},
            }
            for outcome, words in synonyms.items():
                if word in words:
                    return outcome
        return value
