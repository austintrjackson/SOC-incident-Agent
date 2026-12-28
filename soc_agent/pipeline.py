"""The triage pipeline: carries each event through every stage, in order.

    event -> agent (model's answer) -> guardrails (safe decision) -> playbook (actions)

The pipeline doesn't know or care where events come from. The offline runner
feeds it generated events; the Kafka consumer feeds it events from a topic.
Both run exactly the same triage code, so offline mode is the real pipeline
with a different input, not a separate imitation of it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from soc_agent.guardrails import GuardrailResult, Outcome, apply_guardrails, assess, fallback_classify
from soc_agent.models import SecurityEvent
from soc_agent.tools import PlaybookResult, ResponseDesk


@dataclass(frozen=True)
class ProcessedEvent:
    """Everything that happened to one event, for display and the shift report."""

    event: SecurityEvent
    guardrail: GuardrailResult
    playbook: PlaybookResult
    agent_notes: tuple[str, ...]
    model_latency_s: float
    total_latency_s: float


class TriagePipeline:
    """Runs one event at a time through the agent, guardrails and playbook.

    Args:
        desk: The ResponseDesk that runs actions and keeps the shift's records.
        agent: A TriageAgent. None means rules-only mode: the rubric decides
            every event and no model is called.
    """

    def __init__(self, desk: ResponseDesk, agent: Optional[object] = None) -> None:
        self.desk = desk
        self.agent = agent
        self.processed: list[ProcessedEvent] = []

    @property
    def unique(self) -> list[ProcessedEvent]:
        """Processed events, not counting duplicate deliveries."""
        return [p for p in self.processed if not p.playbook.duplicate]

    @property
    def rules_only(self) -> bool:
        return self.agent is None

    async def process(self, event: SecurityEvent) -> ProcessedEvent:
        started = time.perf_counter()
        if self.desk.has_handled(event.event_id):
            # A redelivered event (Kafka is at-least-once). Don't spend model time
            # on it; the desk will record it as a duplicate and take no action.
            guardrail = GuardrailResult(
                fallback_classify(event, "duplicate delivery"), Outcome.FALLBACK,
                assess(event).outcome, None, ("duplicate delivery; not re-triaged",),
            )
            agent_notes, model_latency = (), 0.0
        elif self.agent is None:
            guardrail = GuardrailResult(
                fallback_classify(event, "rules-only mode"), Outcome.FALLBACK,
                assess(event).outcome, None, ("rules-only mode",),
            )
            agent_notes, model_latency = (), 0.0
        else:
            reply = await self.agent.triage(event)
            guardrail = apply_guardrails(reply.raw, event)
            agent_notes, model_latency = reply.notes, reply.latency_s

        playbook = self.desk.respond(event, guardrail.decision)
        processed = ProcessedEvent(event, guardrail, playbook, agent_notes, model_latency,
                                   time.perf_counter() - started)
        self.processed.append(processed)
        return processed
