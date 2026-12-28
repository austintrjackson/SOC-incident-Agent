"""Publish one simulated shift of security events to Kafka.

    python -m soc_agent.producer                       # 20 events, 2 attack chains, 1s apart
    python -m soc_agent.producer --count 30 --delay 0.5 --seed 7

Start the consumer (python -m soc_agent.run --kafka) in another terminal. The
two programs never talk to each other directly: Kafka holds the events until
the consumer is ready for them, so it doesn't matter which one starts first.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from soc_agent.events import generate_shift
from soc_agent.kafka_io import END_OF_SHIFT, KafkaConfig, check_broker, ensure_topic


def main() -> None:
    parser = argparse.ArgumentParser(description="Publish a simulated SOC shift to Kafka.")
    parser.add_argument("--count", type=int, default=20, help="events in the shift (default 20)")
    parser.add_argument("--chains", type=int, default=2, help="hidden attack chains (default 2)")
    parser.add_argument("--seed", type=int, default=42, help="random seed (default 42)")
    parser.add_argument("--delay", type=float, default=1.0, help="seconds between events (default 1)")
    args = parser.parse_args()

    config = KafkaConfig.from_env()
    problem = check_broker(config.bootstrap)
    if problem:
        sys.exit(problem)

    from kafka import KafkaProducer
    from kafka.errors import KafkaError

    try:
        ensure_topic(config)
        producer = KafkaProducer(
            bootstrap_servers=config.bootstrap,
            acks="all",  # wait until the broker has stored each event
        )
    except KafkaError as err:
        sys.exit(f"Couldn't connect to Kafka at {config.bootstrap}: {err}")

    events = generate_shift(count=args.count, attack_chains=args.chains, seed=args.seed)
    print(f"[producer] Publishing {len(events)} events to '{config.topic}' at {config.bootstrap}\n")
    try:
        for i, event in enumerate(events, start=1):
            producer.send(config.topic, key=event.event_id.encode("utf-8"),
                          value=event.model_dump_json().encode("utf-8")).get(timeout=10)
            print(f"[producer] {i:02d}/{len(events)} {event.event_id} "
                  f"{event.event_type.value:<22} {event.host}")
            if i < len(events):
                time.sleep(args.delay)
        producer.send(config.topic, key=b"control",
                      value=json.dumps(END_OF_SHIFT).encode("utf-8")).get(timeout=10)
        print("\n[producer] Sent end-of-shift marker. Done.")
    except KafkaError as err:
        sys.exit(f"[producer] Lost connection to Kafka: {err}")
    except KeyboardInterrupt:
        print("\n[producer] Stopped early. No end-of-shift marker sent; the consumer will keep waiting.")
    finally:
        producer.flush()
        producer.close()


if __name__ == "__main__":
    main()
