#!/usr/bin/env python3
"""Publish one schema-valid event and wait for the Kafka API health metrics."""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timezone
from urllib.error import URLError
from urllib.request import Request, urlopen

from kafka import KafkaProducer


def login(base_url: str) -> str:
    username = os.environ["AIVA_SMOKE_USERNAME"]
    password = os.environ["AIVA_SMOKE_PASSWORD"]
    body = json.dumps({"username": username, "password": password}).encode()
    request = Request(
        f"{base_url.rstrip('/')}/api/auth/login", body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urlopen(request, timeout=5) as response:
        return json.loads(response.read())["access_token"]


def get_health(base_url: str, token: str) -> dict:
    request = Request(
        f"{base_url.rstrip('/')}/api/health?host=live",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urlopen(request, timeout=2) as response:
        return json.loads(response.read())


def main() -> None:
    brokers = os.getenv("AIVA_KAFKA_BROKERS", "localhost:29092").split(",")
    api_url = os.getenv("API_BASE_URL", "http://127.0.0.1:8001")
    topic = os.getenv("AIVA_KAFKA_TOPIC", "raw.events")
    token = login(api_url)

    deadline = time.monotonic() + 60
    while True:
        try:
            before = get_health(api_url, token)
            if before.get("pipeline_metrics", {}).get("consumer_connected"):
                break
        except (URLError, TimeoutError):
            before = None
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Kafka API did not become ready at {api_url}")
        time.sleep(0.5)

    event = {
        "time": datetime.now(timezone.utc).isoformat(),
        "host_id": before["live_host"],
        "pid": os.getpid(),
        "tid": os.getpid(),
        "ppid": 1,
        "uid": os.getuid(),
        "comm": "aiva-kafka-smoke",
        "syscall": "ptrace",
        "category": "memory",
        "args": {"target_pid": os.getpid() + 1, "ptrace_request": 6},
    }
    event["event_id"] = hashlib.sha256(
        json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()

    producer = KafkaProducer(
        bootstrap_servers=[broker.strip() for broker in brokers if broker.strip()],
        max_block_ms=5000,
    )
    try:
        producer.send(
            topic,
            key=event["host_id"].encode(),
            value=json.dumps(event, separators=(",", ":")).encode(),
        ).get(timeout=10)
    finally:
        producer.close(timeout=5)

    previous_nodes = before["nodes"]
    while time.monotonic() < deadline:
        current = get_health(api_url, token)
        metrics = current.get("pipeline_metrics", {})
        if current["nodes"] > previous_nodes and metrics.get("events_per_sec", 0) > 0:
            print(json.dumps({"status": "ok", "event_id": event["event_id"], "health": current}))
            return
        time.sleep(0.25)
    raise RuntimeError("API health did not reflect the published Kafka event")


if __name__ == "__main__":
    main()
