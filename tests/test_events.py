from ipaddress import ip_network

import pytest

from soc_agent.events import EVALUATION_SCENARIOS, evaluation_set, generate_shift
from tests.conftest import FIXED_START

SAFE_RANGES = [ip_network(n) for n in ("203.0.113.0/24", "198.51.100.0/24", "10.0.0.0/24")]


def test_same_seed_gives_the_same_shift():
    assert generate_shift(seed=42, start=FIXED_START) == generate_shift(seed=42, start=FIXED_START)


def test_different_seed_gives_a_different_shift():
    assert generate_shift(seed=42, start=FIXED_START) != generate_shift(seed=7, start=FIXED_START)


@pytest.mark.parametrize("seed", [1, 42, 99])
def test_only_documentation_and_private_ips_are_used(seed):
    for event in generate_shift(count=60, attack_chains=2, seed=seed, start=FIXED_START):
        assert any(event.source_ip in net for net in SAFE_RANGES), event.source_ip


def test_events_are_in_time_order_with_sequential_ids():
    shift = generate_shift(count=30, attack_chains=2, seed=42, start=FIXED_START)
    assert [e.timestamp for e in shift] == sorted(e.timestamp for e in shift)
    assert [e.event_id for e in shift] == [f"EVT-{n:04d}" for n in range(1, 31)]


def test_count_too_small_for_attack_chains_is_an_error():
    with pytest.raises(ValueError):
        generate_shift(count=3, attack_chains=2)


def test_events_survive_a_json_round_trip():
    event = generate_shift(seed=42, start=FIXED_START)[0]
    assert type(event).model_validate_json(event.model_dump_json()) == event


def test_evaluation_set_has_a_failed_and_successful_version_of_each_attack():
    labeled = evaluation_set(start=FIXED_START)
    assert len(labeled) == len(EVALUATION_SCENARIOS) == 13
    assert labeled[0].scenario == "port_scan_blocked"
