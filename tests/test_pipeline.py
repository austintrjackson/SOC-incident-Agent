import asyncio
import json
from collections import namedtuple
from datetime import datetime, timezone

import pytest

from soc_agent.agent import AgentReply
from soc_agent.events import generate_shift
from soc_agent.kafka_io import END_OF_SHIFT, KafkaConfig, KafkaSourceStats, kafka_source, parse_message
from soc_agent.pipeline import TriagePipeline
from soc_agent.report import ShiftInfo, build_report, to_markdown
from soc_agent.tools import ResponseDesk
from tests.conftest import FIXED_START


class CountingAgent:
    """Stands in for the model: always says it doesn't know, and counts calls."""

    def __init__(self):
        self.calls = 0

    async def triage(self, event):
        self.calls += 1
        return AgentReply(None, ("fake",), 0.0)


def run(pipeline, events):
    async def go():
        for event in events:
            await pipeline.process(event)
    asyncio.run(go())


def test_rules_only_shift_escalates_every_attack_chain_stage():
    pipeline = TriagePipeline(ResponseDesk())
    run(pipeline, generate_shift(count=20, attack_chains=2, seed=42, start=FIXED_START))
    assert len(pipeline.desk.escalations) == 7
    assert len(pipeline.desk.incidents) == 10


def test_duplicates_skip_the_model_and_the_counts():
    agent = CountingAgent()
    pipeline = TriagePipeline(ResponseDesk(), agent)
    events = generate_shift(count=6, attack_chains=1, seed=42, start=FIXED_START)
    run(pipeline, events + [events[2]])
    assert agent.calls == 6
    assert len(pipeline.unique) == 6 and len(pipeline.processed) == 7


def test_report_counts_and_markdown():
    pipeline = TriagePipeline(ResponseDesk())
    run(pipeline, generate_shift(count=20, attack_chains=2, seed=42, start=FIXED_START))
    now = datetime.now(timezone.utc)
    report = build_report(pipeline, ShiftInfo("shift_test", "offline", None, 42, now, now, True))
    assert report["by_outcome"] == {"routine": 10, "failed": 3, "succeeded": 7, "unknown": 0}
    assert report["actions"] == {"logged": 10, "incidents_opened": 10, "escalations": 7}
    assert report["open_incidents"][0]["severity"] == "Critical"   # most severe first
    markdown = to_markdown(report)
    assert "7 attack(s) succeeded" in markdown and "| INC-" in markdown


# --- Kafka (with a fake consumer, so no broker is needed) --------------------

@pytest.mark.parametrize("value, expect", [
    (b"not json", "rejected"),
    (json.dumps({"event_id": "EVT-X"}).encode(), "rejected"),
    (json.dumps(END_OF_SHIFT).encode(), "end"),
])
def test_parse_message(value, expect):
    event, is_end, rejection = parse_message(value)
    assert event is None
    assert (rejection is not None) if expect == "rejected" else is_end


def test_kafka_source_skips_bad_messages_and_stops_at_end_of_shift(monkeypatch):
    import kafka

    Record = namedtuple("Record", "offset value")
    events = generate_shift(count=6, attack_chains=1, seed=42, start=FIXED_START)
    values = ([e.model_dump_json().encode() for e in events[:3]] + [b"garbage"]
              + [e.model_dump_json().encode() for e in events[3:]]
              + [json.dumps(END_OF_SHIFT).encode(), events[0].model_dump_json().encode()])
    commits = []

    class FakeConsumer:
        def __init__(self, *args, **kwargs):
            assert kwargs["enable_auto_commit"] is False
            self.queue = list(enumerate(values))

        def poll(self, timeout_ms=0, max_records=None):
            if not self.queue:
                return {}
            offset, value = self.queue.pop(0)
            return {"partition": [Record(offset, value)]}

        def commit(self):
            commits.append(len(values) - len(self.queue) - 1)

        def close(self):
            pass

    monkeypatch.setattr(kafka, "KafkaConsumer", FakeConsumer)

    async def collect():
        stats = KafkaSourceStats()
        received = [e async for e in kafka_source(KafkaConfig(), stats)]
        return received, stats

    received, stats = asyncio.run(collect())
    assert [e.event_id for e in received] == [e.event_id for e in events]   # stopped at the marker
    assert stats.rejected == 1
    assert commits == list(range(8))   # every message committed, in order, after handling
