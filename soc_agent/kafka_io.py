"""Kafka transport: the producer that publishes events and the consumer source
that feeds them to the pipeline.

    producer  (python -m soc_agent.producer)  -> topic "security-events" -> consumer (python -m soc_agent.run --kafka)

Messages are JSON-encoded SecurityEvents, keyed by event ID. The producer ends
each shift with a control message, {"control": "end_of_shift"}, which tells
the consumer to stop (the class demo used the plain string "DONE").

Delivery is at-least-once: the consumer commits a message's offset only after
the event has been fully triaged and acted on. If the consumer crashes halfway
through an event, Kafka delivers that event again on restart, and the
ResponseDesk's duplicate check keeps it from opening a second incident.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import AsyncIterator, Optional

from pydantic import ValidationError

from soc_agent.models import SecurityEvent

END_OF_SHIFT = {"control": "end_of_shift"}


@dataclass(frozen=True)
class KafkaConfig:
    bootstrap: str = "localhost:9092"
    topic: str = "security-events"
    group_id: str = "soc-triage"

    @classmethod
    def from_env(cls) -> "KafkaConfig":
        return cls(
            bootstrap=os.getenv("SOC_KAFKA_BOOTSTRAP", cls.bootstrap),
            topic=os.getenv("SOC_KAFKA_TOPIC", cls.topic),
            group_id=os.getenv("SOC_KAFKA_GROUP", cls.group_id),
        )


def check_broker(bootstrap: str, timeout_s: float = 2.0) -> Optional[str]:
    """Fail fast with a clear message if nothing is listening on the broker's port.
    (Without this, the Kafka client retries silently for about 30 seconds.)"""
    host, _, port = bootstrap.partition(":")
    try:
        with socket.create_connection((host or "localhost", int(port or 9092)), timeout=timeout_s):
            return None
    except (OSError, ValueError):
        return (f"No Kafka broker at {bootstrap}. Start Kafka first "
                f"(bin/kafka-server-start.sh config/server.properties), or use --offline.")


def ensure_topic(config: KafkaConfig) -> None:
    """Create the topic if it doesn't exist yet. Safe to call every time."""
    from kafka.admin import KafkaAdminClient, NewTopic
    from kafka.errors import TopicAlreadyExistsError

    admin = KafkaAdminClient(bootstrap_servers=config.bootstrap, client_id="soc-agent-admin")
    try:
        if config.topic not in admin.list_topics():
            admin.create_topics([NewTopic(config.topic, num_partitions=1, replication_factor=1)])
    except TopicAlreadyExistsError:
        pass
    finally:
        admin.close()


# ---------------------------------------------------------------------------
# Consumer side
# ---------------------------------------------------------------------------

@dataclass
class KafkaSourceStats:
    """Messages that couldn't be used, kept for the shift summary."""

    rejected: int = 0
    reasons: list[str] = field(default_factory=list)


def parse_message(value: bytes) -> tuple[Optional[SecurityEvent], bool, Optional[str]]:
    """Decode one Kafka message.

    Returns (event, is_end_of_shift, rejection_reason). Exactly one of event,
    is_end_of_shift=True or a rejection reason is set. A message that isn't a
    valid SecurityEvent is rejected rather than crashing the consumer: one bad
    message must never stop the whole shift (a "poison message").
    """
    try:
        data = json.loads(value)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None, False, "not valid JSON"
    if isinstance(data, dict) and data.get("control") == END_OF_SHIFT["control"]:
        return None, True, None
    try:
        return SecurityEvent.model_validate(data), False, None
    except ValidationError as err:
        problems = ", ".join(sorted({str(e["loc"][0]) if e["loc"] else "event" for e in err.errors()}))
        return None, False, f"invalid event ({problems})"


async def kafka_source(
    config: KafkaConfig,
    stats: KafkaSourceStats,
    rejected_path: Optional[Path] = None,
) -> AsyncIterator[SecurityEvent]:
    """Yield events from the topic until the end-of-shift message arrives.

    The offset of each event is committed only after the caller has finished
    with it (when the loop asks for the next event), giving at-least-once
    delivery. Rejected messages are written to rejected_path for review.
    """
    from kafka import KafkaConsumer

    consumer = KafkaConsumer(
        config.topic,
        bootstrap_servers=config.bootstrap,
        group_id=config.group_id,
        auto_offset_reset="earliest",   # a new group starts from the oldest message
        enable_auto_commit=False,       # we commit only after an event is fully handled
        max_poll_records=1,
    )
    try:
        while True:
            # poll() blocks, so run it in a thread to keep the event loop free.
            batch = await asyncio.to_thread(consumer.poll, timeout_ms=1000, max_records=1)
            for records in batch.values():
                for record in records:
                    event, is_end, rejection = parse_message(record.value)
                    if is_end:
                        consumer.commit()
                        return
                    if rejection:
                        stats.rejected += 1
                        stats.reasons.append(f"offset {record.offset}: {rejection}")
                        print(f"[kafka] skipped message at offset {record.offset}: {rejection}")
                        if rejected_path:
                            rejected_path.parent.mkdir(parents=True, exist_ok=True)
                            with rejected_path.open("a", encoding="utf-8") as f:
                                f.write(json.dumps({"offset": record.offset, "reason": rejection,
                                                    "value": record.value.decode("utf-8", "replace")})
                                        + "\n")
                        consumer.commit()
                        continue
                    yield event
                    # Reached only after the pipeline finished this event.
                    consumer.commit()
    finally:
        consumer.close()
