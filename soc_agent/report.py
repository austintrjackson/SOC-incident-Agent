"""End-of-shift report, saved as JSON (for tools) and Markdown (for people).

The report answers what a SOC lead asks at shift handoff: how many alerts
came in, how bad they were, which attacks succeeded, what's still open, who
was paged, and how far the AI's verdicts can be trusted.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from soc_agent.models import AttackOutcome, EventType, Severity
from soc_agent.pipeline import TriagePipeline


@dataclass(frozen=True)
class ShiftInfo:
    shift_id: str
    source: str              # "offline" or "kafka"
    model: Optional[str]     # None in rules-only mode
    seed: Optional[int]      # None for Kafka, where the producer chose the events
    started_at: datetime
    ended_at: datetime
    completed: bool          # False if the shift was stopped early
    rejected_messages: int = 0


def build_report(pipeline: TriagePipeline, info: ShiftInfo) -> dict[str, Any]:
    desk, events = pipeline.desk, pipeline.unique
    by_event = {p.event.event_id: p for p in events}
    escalated = {e.incident_id: e for e in desk.escalations}

    incidents = sorted(desk.incidents.values(),
                       key=lambda i: (-i.severity.rank, i.incident_id))
    incident_rows = [{
        "incident_id": inc.incident_id,
        "event_id": inc.event_id,
        "severity": inc.severity.value,
        "attack_outcome": inc.attack_outcome.value if inc.attack_outcome else None,
        "mitre_technique": inc.mitre_technique,
        "event_type": by_event[inc.event_id].event.event_type.value if inc.event_id in by_event else None,
        "host": inc.host,
        "source_ip": inc.source_ip,
        "summary": inc.summary,
        "status": inc.status,
        "escalation_id": escalated[inc.incident_id].escalation_id if inc.incident_id in escalated else None,
        "reason": inc.reason,
    } for inc in incidents]

    report: dict[str, Any] = {
        "shift": {
            "shift_id": info.shift_id,
            "source": info.source,
            "mode": "rules-only" if info.model is None else "ai-agent",
            "model": info.model,
            "seed": info.seed,
            "started_at": info.started_at.isoformat(),
            "ended_at": info.ended_at.isoformat(),
            "duration_s": round((info.ended_at - info.started_at).total_seconds(), 1),
            "completed": info.completed,
        },
        "totals": {
            "events": len(events),
            "duplicate_deliveries": len(pipeline.processed) - len(events),
            "rejected_messages": info.rejected_messages,
        },
        "by_severity": _count(events, lambda p: p.guardrail.decision.severity.value,
                              [s.value for s in Severity]),
        "by_outcome": _count(events, lambda p: p.guardrail.attack_outcome.value,
                             [o.value for o in AttackOutcome]),
        "by_event_type": _count(events, lambda p: p.event.event_type.value,
                                [t.value for t in EventType]),
        "actions": {
            "logged": len(desk.logged_events),
            "incidents_opened": len(desk.incidents),
            "escalations": len(desk.escalations),
        },
        "open_incidents": incident_rows,
        "escalations": [{
            "escalation_id": e.escalation_id,
            "incident_id": e.incident_id,
            "severity": e.severity.value,
            "notified": e.notified,
            "escalated_at": e.escalated_at.isoformat(),
        } for e in desk.escalations],
    }

    if info.model is not None:
        handled = Counter(p.guardrail.outcome.value for p in events)
        model_outcomes = [p for p in events if p.guardrail.model_outcome is not None]
        overruled = sum(p.guardrail.model_outcome is not p.guardrail.attack_outcome
                        for p in model_outcomes)
        latencies = [p.model_latency_s for p in events if p.model_latency_s]
        report["model"] = {
            "name": info.model,
            "accepted": handled.get("accepted", 0),
            "corrected": handled.get("corrected", 0),
            "fallback": handled.get("fallback", 0),
            "outcome_agreed": len(model_outcomes) - overruled,
            "outcome_overruled": overruled,
            "avg_latency_s": round(sum(latencies) / len(latencies), 1) if latencies else None,
        }
    return report


def _count(items, key, order) -> dict[str, int]:
    counts = Counter(key(i) for i in items)
    return {name: counts.get(name, 0) for name in order}


def to_markdown(report: dict[str, Any]) -> str:
    s, t, a = report["shift"], report["totals"], report["actions"]
    outcomes = report["by_outcome"]
    succeeded = outcomes.get("succeeded", 0)
    failed = outcomes.get("failed", 0)
    lines = [
        f"# End-of-Shift Report: {s['shift_id']}",
        "",
        f"**{t['events']} events** triaged from the {s['source']} source in "
        f"{s['duration_s']:.0f} seconds ({'AI agent: ' + s['model'] if s['model'] else 'rules only'})."
        + ("" if s["completed"] else " **The shift was stopped early.**"),
        "",
        f"{succeeded} attack(s) succeeded and {a['escalations']} incident(s) were escalated to the "
        f"on-call manager. {failed} attack(s) were attempted but failed; they have open tickets "
        f"but were not escalated. {a['logged']} routine event(s) were logged only.",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in report["by_severity"].items()],
        "",
        "| Attack outcome | Count |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in report["by_outcome"].items() if v],
        "",
        f"Actions: {a['logged']} logged, {a['incidents_opened']} incidents opened, "
        f"{a['escalations']} escalations.",
    ]
    if t["duplicate_deliveries"] or t["rejected_messages"]:
        lines += ["", f"Kafka: {t['duplicate_deliveries']} duplicate delivery(ies) skipped, "
                      f"{t['rejected_messages']} invalid message(s) rejected."]

    lines += ["", "## Open incidents", ""]
    if report["open_incidents"]:
        lines += ["| Incident | Severity | Outcome | MITRE | Event | Host | Escalated |",
                  "|---|---|---|---|---|---|---|"]
        for i in report["open_incidents"]:
            lines.append(f"| {i['incident_id']} | {i['severity']} | {i['attack_outcome'] or '-'} | "
                         f"{i['mitre_technique'] or '-'} | {i['event_type'] or '-'} | {i['host']} | "
                         f"{i['escalation_id'] or 'no'} |")
        lines += ["", "### Incident details", ""]
        for i in report["open_incidents"]:
            lines += [f"**{i['incident_id']}** ({i['severity']}, {i['summary']}): {i['reason']}", ""]
    else:
        lines.append("No incidents were opened.")

    if "model" in report:
        m = report["model"]
        lines += [
            "", "## AI agent reliability", "",
            f"Model: `{m['name']}`, average {m['avg_latency_s']}s per event.",
            "",
            f"- Answers accepted as-is: {m['accepted']}",
            f"- Answers corrected by guardrails: {m['corrected']}",
            f"- Rule-based fallback (model answer unusable): {m['fallback']}",
            f"- Model's attack outcome agreed with the evidence: {m['outcome_agreed']}, "
            f"overruled: {m['outcome_overruled']}",
            "",
            "Final severities and outcomes are enforced by deterministic guardrails, so a "
            "corrected answer is a model mistake that was caught, not one that reached a ticket.",
        ]
    lines += ["", f"*Shift {s['started_at']} to {s['ended_at']}.*", ""]
    return "\n".join(lines)


def write_report(report: dict[str, Any], shift_dir: Path) -> tuple[Path, Path]:
    shift_dir.mkdir(parents=True, exist_ok=True)
    json_path, md_path = shift_dir / "shift_report.json", shift_dir / "shift_report.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(to_markdown(report), encoding="utf-8")
    return json_path, md_path
