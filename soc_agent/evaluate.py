"""Score the triage pipeline against the labeled evaluation set.

Runs every event in evaluation_set() through the agent and the guardrails,
then compares the answers with the hand-written correct ones. The model and
the final pipeline are scored separately, on both outcome (did the attack
work?) and severity, so you can see what the model gets right on its own and
what the guardrails fix.

    python -m soc_agent.evaluate                       # default model, seed 7
    python -m soc_agent.evaluate --seeds 7 8 9         # three versions of the set
    python -m soc_agent.evaluate --model llama3.2:1b   # compare another model
    python -m soc_agent.evaluate --rules-only          # no model; tests the rubric

Results are also saved as JSON in output/ for the README and later comparison.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from soc_agent.events import LabeledEvent, evaluation_set
from soc_agent.guardrails import GuardrailResult, apply_guardrails
from soc_agent.models import AttackOutcome, Severity


@dataclass(frozen=True)
class Scored:
    labeled: LabeledEvent
    seed: int
    model_severity: Optional[Severity]
    model_outcome: Optional[AttackOutcome]
    result: GuardrailResult
    latency_s: float


def _model_severity(raw: object) -> Optional[Severity]:
    if not isinstance(raw, dict):
        return None
    try:
        return Severity(str(raw.get("severity", "")).strip().capitalize())
    except ValueError:
        return None


def _pct(right: int, total: int) -> str:
    return f"{right}/{total} ({100 * right / total:.0f}%)" if total else "n/a"


async def run(seeds: list[int], model: Optional[str], rules_only: bool) -> tuple[list[Scored], str]:
    agent, model_name = None, "rules-only"
    if not rules_only:
        from soc_agent.agent import AgentConfig, TriageAgent

        config = AgentConfig.from_env()
        if model:
            config = AgentConfig(model=model, host=config.host, timeout_s=config.timeout_s)
        agent = TriageAgent(config)
        model_name = config.model
        print(f"Model: {model_name}")
    else:
        print("Rules only (no model)")

    scored: list[Scored] = []
    for seed in seeds:
        print(f"\n--- evaluation set, seed {seed}")
        for le in evaluation_set(seed=seed):
            if agent:
                reply = await agent.triage(le.event)
                raw, latency = reply.raw, reply.latency_s
            else:
                raw, latency = None, 0.0
            result = apply_guardrails(raw, le.event)
            s = Scored(le, seed, _model_severity(raw), result.model_outcome, result, latency)
            scored.append(s)
            _print_row(s)
    return scored, model_name


def _print_row(s: Scored) -> None:
    le, d = s.labeled, s.result.decision
    mark = lambda ok: "ok" if ok else "XX"  # noqa: E731
    m_out = s.model_outcome.value if s.model_outcome else "-"
    m_sev = s.model_severity.value if s.model_severity else "-"
    print(f"{le.event.event_id} {le.scenario:<24} "
          f"outcome exp {le.expected_outcome.value:<9} model {m_out:<9} "
          f"| severity exp {le.expected_severity.value:<8} model {m_sev:<8} "
          f"final {d.severity.value:<8} {mark(d.severity is le.expected_severity)} "
          f"{s.result.outcome.value} ({s.latency_s:.0f}s)")
    if s.model_outcome and s.model_outcome is not le.expected_outcome:
        print(f"{'':9}model reason: {d.reason}")


def summarize(scored: list[Scored], rules_only: bool) -> dict:
    n = len(scored)
    final_sev = sum(s.result.decision.severity is s.labeled.expected_severity for s in scored)
    final_out = sum(s.result.attack_outcome is s.labeled.expected_outcome for s in scored)
    summary = {
        "events": n,
        "final_severity_correct": final_sev,
        "final_outcome_correct": final_out,
        "guardrail_outcomes": dict(Counter(s.result.outcome.value for s in scored)),
    }
    print("\n===== SUMMARY =====")
    if not rules_only:
        model_sev = sum(s.model_severity is s.labeled.expected_severity for s in scored)
        model_out = sum(s.model_outcome is s.labeled.expected_outcome for s in scored)
        avg = sum(s.latency_s for s in scored) / n if n else 0.0
        summary.update(model_severity_correct=model_sev, model_outcome_correct=model_out,
                       avg_latency_s=round(avg, 1))
        print(f"Model alone   outcome {_pct(model_out, n):<14} severity {_pct(model_sev, n)}")
    print(f"After guards  outcome {_pct(final_out, n):<14} severity {_pct(final_sev, n)}")
    print(f"Guardrail handling: {summary['guardrail_outcomes']}"
          + (f" | avg {summary['avg_latency_s']}s per event" if not rules_only else ""))
    return summary


def save(scored: list[Scored], summary: dict, model: str, seeds: list[int]) -> Path:
    out_dir = Path("output")
    out_dir.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = out_dir / f"evaluation_{stamp}.json"
    rows = [{
        "seed": s.seed,
        "event_id": s.labeled.event.event_id,
        "scenario": s.labeled.scenario,
        "expected_severity": s.labeled.expected_severity.value,
        "expected_outcome": s.labeled.expected_outcome.value,
        "model_severity": s.model_severity.value if s.model_severity else None,
        "model_outcome": s.model_outcome.value if s.model_outcome else None,
        "final_severity": s.result.decision.severity.value,
        "final_outcome": s.result.attack_outcome.value,
        "handling": s.result.outcome.value,
        "notes": list(s.result.notes),
        "reason": s.result.decision.reason,
        "latency_s": round(s.latency_s, 1),
    } for s in scored]
    path.write_text(json.dumps({"model": model, "seeds": seeds, "summary": summary,
                                "results": rows}, indent=2))
    return path


def main() -> None:
    parser = argparse.ArgumentParser(description="Score the triage pipeline on labeled events.")
    parser.add_argument("--seeds", type=int, nargs="+", default=[7],
                        help="evaluation set seeds; each seed is one 13-event set")
    parser.add_argument("--model", help="Ollama model to use (default: SOC_OLLAMA_MODEL or llama3.2:3b)")
    parser.add_argument("--rules-only", action="store_true",
                        help="skip the model and score the rule-based rubric alone")
    args = parser.parse_args()

    scored, model_name = asyncio.run(run(args.seeds, args.model, args.rules_only))
    summary = summarize(scored, args.rules_only)
    path = save(scored, summary, model_name, args.seeds)
    print(f"Saved results to {path}")


if __name__ == "__main__":
    main()
