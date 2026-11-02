#!/usr/bin/env python3
"""Record validated raw.events Kafka messages as JSONL for reviewed replay."""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from chronos.sensors.kafka_consumer import decode_and_validate_event


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--brokers", required=True)
    parser.add_argument("--topic", default="raw.events")
    parser.add_argument("--duration", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    from kafka import KafkaConsumer

    consumer = KafkaConsumer(args.topic, bootstrap_servers=args.brokers.split(","),
                             auto_offset_reset="latest", enable_auto_commit=False,
                             consumer_timeout_ms=1000)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + args.duration
    written = 0
    try:
        with args.out.open("a", encoding="utf-8") as output:
            while time.monotonic() < deadline:
                for message in consumer:
                    event = decode_and_validate_event(message.value)
                    output.write(json.dumps(event, separators=(",", ":"), ensure_ascii=False) + "\n")
                    written += 1
                    if time.monotonic() >= deadline:
                        break
    finally:
        consumer.close()
    print(f"recorded {written} validated events to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
