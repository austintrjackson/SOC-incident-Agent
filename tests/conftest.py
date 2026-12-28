"""Shared test helpers. No test needs Ollama or Kafka."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from soc_agent.events import evaluation_set
from soc_agent.models import SecurityEvent

FIXED_START = datetime(2026, 12, 23, 22, 0, tzinfo=timezone.utc)


def make_event(event_type: str = "port_scan", raw_message: str = "Scan of 40 ports, dropped",
               event_id: str = "EVT-0001", host: str = "web-01") -> SecurityEvent:
    return SecurityEvent(event_id=event_id, timestamp=FIXED_START, source_ip="203.0.113.45",
                         host=host, user="jsmith", event_type=event_type, raw_message=raw_message)


@pytest.fixture
def labeled():
    """The 13-event evaluation set, keyed by scenario name."""
    return {le.scenario: le for le in evaluation_set(seed=7, start=FIXED_START)}
