"""Run one SOC shift from the command line.

    python -m soc_agent.run --offline                 # generated shift, AI agent on Ollama
    python -m soc_agent.run --offline --rules-only    # no model needed; runs in seconds
    python -m soc_agent.run --offline --count 30 --chains 2 --seed 7
    python -m soc_agent.run --kafka                   # read events from Kafka (start the producer too)

Each run gets its own folder, output/shift_<time>/, holding the audit log of
every action taken during the shift and the end-of-shift report
(shift_report.md for people, shift_report.json for tools).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator, Iterable, Optional

from soc_agent.events import generate_shift
from soc_agent.models import SecurityEvent, Severity
from soc_agent.pipeline import ProcessedEvent, TriagePipeline
from soc_agent.report import ShiftInfo, build_report, write_report
from soc_agent.tools import ResponseDesk

# Terminal colors, turned off automatically when output isn't a terminal.
_COLOR = sys.stdout.isatty()
_SEVERITY_COLOR = {Severity.LOW: "32", Severity.MEDIUM: "33", Severity.HIGH: "31",
                   Severity.CRITICAL: "1;31"}


def _paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


async def offline_source(events: Iterable[SecurityEvent], delay_s: float) -> AsyncIterator[SecurityEvent]:
    """Stream generated events one at a time, like a live feed."""
    for event in events:
        yield event
        if delay_s:
            await asyncio.sleep(delay_s)


def check_ollama(host: str, model: str) -> Optional[str]:
    """Return a problem description if Ollama isn't reachable or the model isn't
    pulled, so the user gets one clear message instead of an error per event."""
    try:
        with urllib.request.urlopen(f"{host.rstrip('/')}/api/tags", timeout=3) as response:
            names = {m.get("name", "") for m in json.load(response).get("models", [])}
    except (urllib.error.URLError, OSError, ValueError):
        return f"Can't reach Ollama at {host}. Start the Ollama app, or use --rules-only."
    if model not in names and f"{model}:latest" not in names:
        return f"Model {model!r} isn't pulled. Run: ollama pull {model}  (or use --rules-only)"
    return None


def print_event(p: ProcessedEvent) -> None:
    e, d, r = p.event, p.guardrail.decision, p.playbook
    severity = _paint(f"{d.severity.value:<8}", _SEVERITY_COLOR[d.severity])
    outcome = p.guardrail.attack_outcome.value
    if r.escalation_id:
        action = f"incident {r.incident_id} + escalation {r.escalation_id}"
    elif r.incident_id:
        action = f"incident {r.incident_id}"
    else:
        action = "logged"
    if r.duplicate:
        print(f"{e.timestamp:%H:%M} {e.event_id} {e.event_type.value:<22} {e.host:<15} "
              f"-> duplicate delivery, already handled; skipped")
        return
    timing = f"{p.model_latency_s:.0f}s" if p.model_latency_s else ""
    print(f"{e.timestamp:%H:%M} {e.event_id} {e.event_type.value:<22} {e.host:<15} "
          f"{severity} {outcome:<9} -> {action}  "
          f"[{p.guardrail.outcome.value}{', ' + timing if timing else ''}]")
    print(f"{'':16}{d.reason}")
    if p.guardrail.notes and p.guardrail.outcome.value != "fallback":
        print(_paint(f"{'':16}guardrails: {'; '.join(p.guardrail.notes)}", "2"))


def print_summary(pipeline: TriagePipeline) -> None:
    desk, processed = pipeline.desk, pipeline.unique
    duplicates = len(pipeline.processed) - len(processed)
    by_severity = Counter(p.guardrail.decision.severity.value for p in processed)
    by_outcome = Counter(p.guardrail.attack_outcome.value for p in processed)
    handling = Counter(p.guardrail.outcome.value for p in processed)
    print("\n" + "=" * 70)
    print(f"Shift complete: {len(processed)} events"
          + (f" ({duplicates} duplicate {'delivery' if duplicates == 1 else 'deliveries'} skipped)"
             if duplicates else ""))
    print("  Severity : " + ", ".join(f"{s.value} {by_severity.get(s.value, 0)}" for s in Severity))
    print("  Outcome  : " + ", ".join(f"{k} {v}" for k, v in sorted(by_outcome.items())))
    print(f"  Actions  : {len(desk.logged_events)} logged, {len(desk.incidents)} incidents, "
          f"{len(desk.escalations)} escalations")
    if not pipeline.rules_only:
        print("  Model    : " + ", ".join(f"{k} {v}" for k, v in sorted(handling.items())))
    if desk.escalations:
        print("  Escalated incidents:")
        for esc in desk.escalations:
            inc = desk.incidents[esc.incident_id]
            print(f"    {inc.incident_id} {inc.severity.value:<8} {inc.mitre_technique or '-':<10} "
                  f"{inc.summary}")
    print("=" * 70)


async def run_shift(pipeline: TriagePipeline, source: AsyncIterator[SecurityEvent]) -> None:
    async for event in source:
        print_event(await pipeline.process(event))


def build_pipeline(args: argparse.Namespace, audit_path: Path) -> TriagePipeline:
    if args.rules_only:
        return TriagePipeline(ResponseDesk(audit_path=audit_path))

    from soc_agent.agent import AgentConfig, TriageAgent

    config = AgentConfig.from_env()
    if args.model:
        config = AgentConfig(model=args.model, host=config.host, timeout_s=config.timeout_s)
    # Check before creating anything, so a failed start leaves no empty shift folder.
    problem = check_ollama(config.host, config.model)
    if problem:
        sys.exit(problem)
    print(f"Model: {config.model} at {config.host}")
    return TriagePipeline(ResponseDesk(audit_path=audit_path), TriageAgent(config))


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Run one SOC shift through the triage pipeline.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--offline", action="store_true", help="use generated events, no Kafka needed")
    mode.add_argument("--kafka", action="store_true",
                      help="read events from the Kafka topic (run python -m soc_agent.producer too)")
    parser.add_argument("--rules-only", action="store_true", help="skip the AI model; rubric decides")
    parser.add_argument("--model", help="Ollama model (default: SOC_OLLAMA_MODEL or llama3.2:3b)")
    parser.add_argument("--count", type=int, default=20, help="events in the shift (default 20)")
    parser.add_argument("--chains", type=int, default=2, help="hidden attack chains (default 2)")
    parser.add_argument("--seed", type=int, default=42, help="random seed (default 42)")
    parser.add_argument("--delay", type=float, default=None,
                        help="seconds between events (default 0.5 rules-only, 0 with the model)")
    args = parser.parse_args(argv)

    kafka_config = None
    if args.kafka:
        from soc_agent.kafka_io import KafkaConfig, check_broker

        kafka_config = KafkaConfig.from_env()
        problem = check_broker(kafka_config.bootstrap)
        if problem:
            sys.exit(problem)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    shift_dir = Path("output") / f"shift_{stamp}"
    pipeline = build_pipeline(args, shift_dir / "audit_log.jsonl")
    mode = "rules only" if args.rules_only else "AI agent + guardrails"
    kafka_stats = None

    if kafka_config:
        from soc_agent.kafka_io import KafkaSourceStats, ensure_topic, kafka_source

        ensure_topic(kafka_config)
        kafka_stats = KafkaSourceStats()
        source = kafka_source(kafka_config, kafka_stats, shift_dir / "rejected_messages.jsonl")
        print(f"Kafka shift: listening on '{kafka_config.topic}' at {kafka_config.bootstrap} "
              f"(group '{kafka_config.group_id}'), {mode}")
        print("Waiting for events. Start the producer: python -m soc_agent.producer\n")
    else:
        events = generate_shift(count=args.count, attack_chains=args.chains, seed=args.seed)
        delay = args.delay if args.delay is not None else (0.5 if args.rules_only else 0.0)
        source = offline_source(events, delay)
        print(f"Offline shift: {len(events)} events, {args.chains} hidden attack chain(s), "
              f"seed {args.seed}, {mode}\n")

    started_at, completed = datetime.now(timezone.utc), True
    try:
        asyncio.run(run_shift(pipeline, source))
    except KeyboardInterrupt:
        completed = False
        print("\nStopped early (Ctrl+C). Summarizing what was processed.")
    print_summary(pipeline)
    if kafka_stats and kafka_stats.rejected:
        print(f"Rejected {kafka_stats.rejected} bad message(s): "
              f"{shift_dir / 'rejected_messages.jsonl'}")

    info = ShiftInfo(
        shift_id=f"shift_{stamp}",
        source="kafka" if kafka_config else "offline",
        model=None if pipeline.rules_only else pipeline.agent.config.model,
        seed=None if kafka_config else args.seed,
        started_at=started_at,
        ended_at=datetime.now(timezone.utc),
        completed=completed,
        rejected_messages=kafka_stats.rejected if kafka_stats else 0,
    )
    json_path, md_path = write_report(build_report(pipeline, info), shift_dir)
    print(f"Shift report: {md_path} (and {json_path.name})")
    print(f"Audit log:    {shift_dir / 'audit_log.jsonl'}")


if __name__ == "__main__":
    main()
