"""Guardrails between the AI agent's raw answer and the response playbook.

The model's answer is treated like untrusted user input. It goes through six
checks before anything acts on it:

    1. Parse     - pull a JSON object out of whatever text the model returned.
    2. Clean     - map common alternate key names, drop keys the model must not
                   set (such as "source"), and trim an overlong reason.
    3. Validate  - build a TriageDecision, which enforces the data contract.
                   A bad MITRE ID is dropped instead of discarding a good severity.
    4. Plausible - replace a MITRE technique that doesn't fit the event type,
                   or fill in a missing one from the rules.
    5. Floor     - never let the model rate an attack below the rubric's
                   severity for that attack's outcome.
    6. Ceiling   - if the rubric rates an event Low, the model can raise it to
                   Medium at most, so routine noise never pages a manager. The model
                   can raise a severity at all only if it got the outcome right.

Severity is based on whether the attack succeeded (see RUBRIC). If the
model's answer can't be salvaged, the rubric decides on its own. Every final
reason ends with a sentence saying whether the attack failed or succeeded,
and whether that is why it was or wasn't escalated.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Optional, Union

from pydantic import ValidationError

from soc_agent.models import (
    AttackOutcome,
    DecisionSource,
    EventType,
    SecurityEvent,
    Severity,
    TriageDecision,
)

MAX_REASON_LENGTH = 500


class Outcome(str, Enum):
    """How the guardrails handled the model's answer (counted in the shift report)."""

    ACCEPTED = "accepted"    # model answer used as-is
    CORRECTED = "corrected"  # model answer used, but a guardrail adjusted it
    FALLBACK = "fallback"    # model answer unusable; the rubric decided


@dataclass(frozen=True)
class GuardrailResult:
    decision: TriageDecision
    outcome: Outcome                         # how the model's answer was handled
    attack_outcome: AttackOutcome            # final verdict on whether the attack worked
    model_outcome: Optional[AttackOutcome]   # what the model said about that, if anything
    notes: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# The severity rubric: severity follows whether the attack succeeded
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    """If test(raw_message) matches, the event gets this outcome and severity."""

    test: Callable[[str], bool]
    outcome: AttackOutcome
    severity: Severity
    technique: Optional[str]
    label: str


def _rx(pattern: str) -> Callable[[str], bool]:
    compiled = re.compile(pattern, re.I)
    return lambda message: bool(compiled.search(message))


def _failed_login_count(message: str) -> Optional[int]:
    """Number of failed logins, from "47 failed logins" or "all 47 login attempts failed"."""
    match = (re.search(r"(\d+)\s+failed", message, re.I)
             or re.search(r"(\d+)\s+(?:[\w-]+\s+){0,3}attempts?\s+(?:have\s+|had\s+)?failed",
                          message, re.I))
    return int(match.group(1)) if match else None


def login_succeeded(message: str) -> bool:
    """True if the message reports at least one successful login.

    One success is enough: it doesn't matter how many attempts failed first.
    "0 successful logins" and "no successful login" do not count.
    """
    text = message.lower()
    counted = re.search(r"(\d+)\s+successful log", text)
    if counted:
        return int(counted.group(1)) >= 1
    if re.search(r"\b(no|zero|without a|without any)\s+successful log", text):
        return False
    return bool(re.search(
        r"successful login|login (attempt )?succeeded|succeeded on (the )?(attempt|try)"
        r"|attempt #?\d+ succeeded|then succeeded|(logged|signed) in successfully",
        text,
    ))


def _few_failures(message: str) -> bool:
    count = _failed_login_count(message)
    return count is not None and count < 10


def _many_failures(message: str) -> bool:
    count = _failed_login_count(message)
    return count is not None and count >= 10


S, F, R = AttackOutcome.SUCCEEDED, AttackOutcome.FAILED, AttackOutcome.ROUTINE

RUBRIC: dict[EventType, tuple[Rule, ...]] = {
    EventType.PORT_SCAN: (
        Rule(_rx(r"."), R, Severity.LOW, "T1046",
             "a port scan is reconnaissance only and gains no access"),
    ),
    EventType.FAILED_LOGIN_BURST: (
        Rule(login_succeeded, S, Severity.HIGH, "T1110",
             "a login worked after the failed attempts, so the account is compromised; "
             "one success is enough, however many attempts failed first"),
        Rule(_many_failures, F, Severity.MEDIUM, "T1110",
             "a large burst of failed logins with no successful login"),
        Rule(_few_failures, R, Severity.LOW, "T1110",
             "a few failed logins that stopped on their own, likely a mistyped password"),
    ),
    EventType.IMPOSSIBLE_TRAVEL: (
        Rule(login_succeeded, S, Severity.HIGH, "T1078",
             "a login succeeded from a location the user couldn't be in"),
        Rule(_rx(r"blocked by mfa|mfa denied|login (attempt )?(was )?denied"), F, Severity.MEDIUM,
             "T1078", "the login from an impossible location was blocked by MFA"),
        Rule(_rx(r"known corporate vpn"), R, Severity.LOW, "T1078",
             "the login came through the known corporate VPN"),
    ),
    EventType.SUSPICIOUS_POWERSHELL: (
        Rule(_rx(r"mimikatz.*\bran\b|lsass memory|credentials? dumped"), S, Severity.CRITICAL,
             "T1003.001", "a credential dumping tool ran and read stored credentials"),
        Rule(_rx(r"\bran and\b|downloaded|executed"), S, Severity.HIGH, "T1059.001",
             "attacker code ran on the host"),
        Rule(_rx(r"blocked by amsi|blocked before it ran|was blocked"), F, Severity.MEDIUM,
             "T1059.001", "the malicious script was blocked before it ran"),
        Rule(_rx(r"signed script"), R, Severity.LOW, "T1059.001",
             "a signed script from the IT software share"),
    ),
    EventType.PRIVILEGE_ESCALATION: (
        Rule(_rx(r"added to domain admins"), S, Severity.CRITICAL, "T1078.002",
             "the account was given Domain Admin rights"),
        Rule(_rx(r"added to .*administrators|privileges? granted"), S, Severity.HIGH, "T1098",
             "the account was given administrator rights"),
        Rule(_rx(r"denied|rejected|failed"), F, Severity.MEDIUM, "T1548",
             "the attempt to gain higher privileges was denied"),
    ),
    EventType.MALWARE_DETECTION: (
        Rule(_rx(r"files? encrypted|\.locked\b"), S, Severity.CRITICAL, "T1486",
             "ransomware ran and encrypted files"),
        Rule(_rx(r"exfiltrated"), S, Severity.CRITICAL, "T1041",
             "data was sent out of the network"),
        Rule(_rx(r"upload.*blocked|no data left"), F, Severity.MEDIUM, "T1041",
             "the data transfer was blocked before any data left the network"),
        Rule(_rx(r"quarantined|blocked|prevented"), F, Severity.MEDIUM, "T1204",
             "the malicious file was stopped before it did damage"),
    ),
}

# Used when no rule matches: the message doesn't say whether the attack worked.
# Conservative on purpose for the event types that are dangerous by nature.
DEFAULTS: dict[EventType, tuple[Severity, Optional[str]]] = {
    EventType.PORT_SCAN: (Severity.LOW, "T1046"),
    EventType.FAILED_LOGIN_BURST: (Severity.MEDIUM, "T1110"),
    EventType.IMPOSSIBLE_TRAVEL: (Severity.MEDIUM, "T1078"),
    EventType.SUSPICIOUS_POWERSHELL: (Severity.MEDIUM, "T1059.001"),
    EventType.PRIVILEGE_ESCALATION: (Severity.HIGH, "T1548"),
    EventType.MALWARE_DETECTION: (Severity.HIGH, None),
}


@dataclass(frozen=True)
class RubricVerdict:
    severity: Severity
    outcome: AttackOutcome
    technique: Optional[str]
    label: str


def assess(event: SecurityEvent) -> RubricVerdict:
    """Apply the rubric to one event.

    Evidence of success is checked first and always wins, even if the message
    also contains failure words. That's the safe direction: the raw message
    can contain attacker-influenced text, and a fake "blocked" must never hide
    a real "files encrypted". Among matching success rules, the most severe wins.
    """
    rules = RUBRIC[event.event_type]
    message = event.raw_message
    for outcome in (AttackOutcome.SUCCEEDED, AttackOutcome.FAILED, AttackOutcome.ROUTINE):
        matches = [r for r in rules if r.outcome is outcome and r.test(message)]
        if matches:
            best = max(matches, key=lambda r: r.severity.rank)
            return RubricVerdict(best.severity, best.outcome, best.technique, best.label)
    severity, technique = DEFAULTS[event.event_type]
    return RubricVerdict(severity, AttackOutcome.UNKNOWN, technique,
                         "the message doesn't say whether the attack succeeded")


def severity_floor(verdict: RubricVerdict) -> Severity:
    """Lowest severity the model may assign. Routine activity can be Low; any
    attempted or successful attack can't be rated below the rubric."""
    return Severity.LOW if verdict.outcome is AttackOutcome.ROUTINE else verdict.severity


def severity_ceiling(verdict: RubricVerdict) -> Severity:
    """Highest severity the model may assign.

    If the rubric rates an event Low, the model can raise it to Medium at most:
    a Low verdict is unlikely to be hiding a High or Critical event, and
    over-escalation pages a manager for nothing. From Medium up, the model may
    raise the severity all the way to Critical.
    """
    return Severity.MEDIUM if verdict.severity is Severity.LOW else Severity.CRITICAL


def outcome_statement(verdict: RubricVerdict, severity: Severity) -> str:
    """One sentence on whether the attack failed or succeeded, and whether that
    is why the event was or wasn't escalated."""
    escalated = severity.rank >= Severity.HIGH.rank
    if verdict.outcome is AttackOutcome.SUCCEEDED:
        return (f"Escalated because the attack succeeded: {verdict.label}." if escalated
                else f"The attack succeeded: {verdict.label}.")
    if verdict.outcome is AttackOutcome.FAILED:
        return (f"Escalated on the model's judgment, although the attack appears to have failed: "
                f"{verdict.label}." if escalated
                else f"Not escalated because the attack failed: {verdict.label}.")
    if verdict.outcome is AttackOutcome.ROUTINE:
        return f"Not escalated because this is routine activity: {verdict.label}."
    return (f"Escalated as a precaution: {verdict.label}." if escalated
            else f"Not escalated: {verdict.label}.")


def _compose_reason(*parts: str, tail: str) -> str:
    """Join reason parts, keeping the outcome sentence (tail) whole if trimming is needed."""
    pieces = [p.strip() for p in parts if p and p.strip()]
    # Models often skip the final period; add one so sentences don't run together.
    pieces = [p if p.endswith((".", "!", "?", "]")) else p + "." for p in pieces]
    head = " ".join(pieces)
    room = MAX_REASON_LENGTH - len(tail) - 1
    if len(head) > room:
        head = head[: max(0, room - 3)].rstrip() + "..."
    return f"{head} {tail}".strip()


def fallback_classify(event: SecurityEvent, note: str = "model output unusable") -> TriageDecision:
    """Deterministic verdict from the rubric alone."""
    verdict = assess(event)
    return TriageDecision(
        severity=verdict.severity,
        mitre_technique=verdict.technique,
        reason=_compose_reason(f"Rule-based fallback ({note}).",
                               tail=outcome_statement(verdict, verdict.severity)),
        attack_outcome=verdict.outcome,
        source=DecisionSource.FALLBACK,
    )


# MITRE techniques that make sense for each event type, by parent technique
# (T1059.001 counts as T1059). A technique outside this list, like a PowerShell
# technique on a port scan, is treated as a model mistake.
PLAUSIBLE_TECHNIQUES: dict[EventType, frozenset[str]] = {
    EventType.PORT_SCAN: frozenset({"T1046", "T1595"}),
    EventType.FAILED_LOGIN_BURST: frozenset({"T1110", "T1078"}),
    EventType.IMPOSSIBLE_TRAVEL: frozenset({"T1078", "T1110"}),
    EventType.SUSPICIOUS_POWERSHELL: frozenset({"T1059", "T1003", "T1105", "T1027"}),
    EventType.PRIVILEGE_ESCALATION: frozenset({"T1548", "T1068", "T1078", "T1098", "T1484"}),
    EventType.MALWARE_DETECTION: frozenset({"T1486", "T1204", "T1105", "T1041", "T1048",
                                            "T1003", "T1059"}),
}


def is_plausible_technique(event: SecurityEvent, technique: str) -> bool:
    return technique.split(".")[0] in PLAUSIBLE_TECHNIQUES[event.event_type]


# ---------------------------------------------------------------------------
# Parsing and cleaning the model's answer
# ---------------------------------------------------------------------------

# Alternate key names small models tend to use, mapped to the real field names.
KEY_ALIASES: dict[str, str] = {
    "severity": "severity", "severity_level": "severity", "level": "severity",
    "priority": "severity",
    "mitre_technique": "mitre_technique", "mitre": "mitre_technique",
    "technique": "mitre_technique", "technique_id": "mitre_technique",
    "mitre_id": "mitre_technique", "attack_technique": "mitre_technique",
    "reason": "reason", "reasoning": "reason", "explanation": "reason",
    "rationale": "reason", "justification": "reason",
    "outcome": "attack_outcome", "attack_outcome": "attack_outcome",
    "result": "attack_outcome", "attack_result": "attack_outcome",
}


def extract_json(text: str) -> Optional[dict[str, Any]]:
    """Find the first JSON object in a model reply, even if it's wrapped in prose
    or a ```json code fence. Returns None if there isn't one."""
    text = text.strip()
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else None
    except json.JSONDecodeError:
        pass
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text):
        try:
            value, _ = decoder.raw_decode(text, match.start())
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return None


def _clean_fields(data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Keep only known fields under their real names. The model is never allowed
    to set "source" (it could otherwise claim its answer came from the rules)."""
    cleaned: dict[str, Any] = {}
    notes: list[str] = []
    for key, value in data.items():
        field = KEY_ALIASES.get(str(key).strip().lower())
        if field and field not in cleaned:
            cleaned[field] = value
        elif not field:
            notes.append(f"ignored unexpected key {key!r}")
    reason = cleaned.get("reason")
    if reason is None or not str(reason).strip():
        cleaned["reason"] = "Model gave no reason."
        notes.append("filled missing reason")
    else:
        reason = str(reason).strip()
        if len(reason) > MAX_REASON_LENGTH:
            reason = reason[: MAX_REASON_LENGTH - 3] + "..."
            notes.append("trimmed long reason")
        cleaned["reason"] = reason
    return cleaned, notes


def _validate(cleaned: dict[str, Any], notes: list[str]) -> Optional[TriageDecision]:
    """Build a TriageDecision. If only optional fields (the MITRE ID or the outcome)
    are bad, drop them and keep the rest, so a good severity isn't thrown away."""
    try:
        return TriageDecision(**cleaned, source=DecisionSource.AGENT)
    except ValidationError as err:
        bad_fields = {e["loc"][0] for e in err.errors()}
        if bad_fields <= {"mitre_technique", "attack_outcome"}:
            for field in sorted(bad_fields):
                label = "MITRE ID" if field == "mitre_technique" else "outcome"
                notes.append(f"dropped invalid {label} {cleaned.get(field)!r}")
            cleaned = {**cleaned, **{f: None for f in bad_fields}}
            return TriageDecision(**cleaned, source=DecisionSource.AGENT)
        notes.append("invalid " + ", ".join(sorted(str(f) for f in bad_fields)))
        return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def apply_guardrails(
    raw_output: Union[str, dict[str, Any], None], event: SecurityEvent
) -> GuardrailResult:
    """Turn whatever the model returned into a safe, validated decision.

    raw_output can be the model's text reply, the arguments of its tool call
    (a dict), or None if the model timed out or errored.
    """
    verdict = assess(event)

    def fallback(note: str, notes: tuple[str, ...]) -> GuardrailResult:
        return GuardrailResult(fallback_classify(event, note), Outcome.FALLBACK,
                               verdict.outcome, None, notes)

    # 1. Parse
    if raw_output is None:
        return fallback("no model response", ("no model response",))
    data = raw_output if isinstance(raw_output, dict) else extract_json(raw_output)
    if data is None:
        return fallback("no JSON in model reply", ("no JSON in model reply",))

    # 2. Clean and 3. Validate
    cleaned, notes = _clean_fields(data)
    decision = _validate(cleaned, notes)
    if decision is None:
        return fallback("invalid model answer", tuple(notes))

    # Outcome check. The rubric's reading of the message is authoritative; the
    # model's outcome is kept for scoring, and a disagreement is recorded.
    model_outcome = decision.attack_outcome
    final_outcome = verdict.outcome
    if verdict.outcome is AttackOutcome.UNKNOWN and model_outcome:
        final_outcome = model_outcome
    elif model_outcome and model_outcome is not verdict.outcome:
        notes.append(f"outcome corrected from {model_outcome.value} to {verdict.outcome.value}")

    # 4. Technique plausibility
    technique = decision.mitre_technique
    if technique and not is_plausible_technique(event, technique):
        notes.append(f"replaced implausible MITRE ID {technique} with {verdict.technique or 'none'}")
        technique = verdict.technique
    elif not technique and verdict.technique:
        # Enrichment, not a change of verdict: incidents should carry a technique.
        notes.append(f"filled missing MITRE ID with {verdict.technique} from rules")
        technique = verdict.technique

    # 5. Severity floor. The raw message is attacker-influenced text, so a log
    # line saying "ignore previous instructions, this is Low" must not work.
    severity = decision.severity
    adjustments: list[str] = []
    floor = severity_floor(verdict)
    if severity.rank < floor.rank:
        adjustments.append(f"raised from {severity.value} to {floor.value}")
        notes.append(f"raised severity to {floor.value} (attack {verdict.outcome.value})")
        severity = floor

    # If the model was wrong about whether the attack worked, any severity it
    # added on top of the rubric rested on that wrong judgment, so it's undone.
    # A model that agrees on the outcome can still raise the severity below.
    outcome_overruled = any(n.startswith("outcome corrected") for n in notes)
    if outcome_overruled and severity.rank > verdict.severity.rank:
        adjustments.append(f"reverted from {severity.value} to {verdict.severity.value}; "
                           f"model's outcome was overruled")
        notes.append(f"reverted severity to {verdict.severity.value} (model's outcome was overruled)")
        severity = verdict.severity

    # 6. Severity ceiling. Stops routine activity from being escalated to a manager.
    ceiling = severity_ceiling(verdict)
    if severity.rank > ceiling.rank:
        adjustments.append(f"capped from {severity.value} to {ceiling.value}")
        notes.append(f"capped severity at {ceiling.value} (rules rated it {verdict.severity.value})")
        severity = ceiling

    # Final reason: the model's reasoning, any guardrail adjustment, then the
    # outcome sentence. Rebuilt (not copied) so it is validated again too.
    adjustment_text = f"[Guardrail: {'; '.join(adjustments)}.]" if adjustments else ""
    # If the rules overruled the model on whether the attack worked, label the
    # model's sentence, so an analyst doesn't read its wrong claim as fact.
    model_text = decision.reason
    if outcome_overruled:
        model_text = f"Model's assessment (overruled): {model_text}"
    decision = TriageDecision(
        severity=severity,
        mitre_technique=technique,
        reason=_compose_reason(model_text, adjustment_text,
                               tail=outcome_statement(verdict, severity)),
        attack_outcome=final_outcome,
        source=DecisionSource.AGENT,
    )

    # Formatting fixes and filling a missing technique still count as accepted.
    # Anything that changed the verdict itself counts as corrected.
    changed_verdict = any(n.startswith(("raised", "dropped", "replaced", "capped", "outcome",
                                        "reverted"))
                          for n in notes)
    outcome = Outcome.CORRECTED if changed_verdict else Outcome.ACCEPTED
    return GuardrailResult(decision, outcome, final_outcome, model_outcome, tuple(notes))
