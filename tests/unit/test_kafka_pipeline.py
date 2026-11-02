import asyncio

from ai.feature_extraction.extractor import FeatureExtractor
from chronos.api.state import SecurityState
import json
import hashlib
import hmac
from datetime import datetime, timezone
from typing import NamedTuple

import pytest

from chronos.sensors.kafka_consumer import (
    InvalidTelemetry,
    consumer_lag,
    dead_letter,
    decode_and_validate_event,
    process_polled_records,
    commit_processed_offsets,
    process_kafka_event,
)
from chronos.sensors.metrics import PipelineMetrics
from chronos.sensors.event_dedup import EventDeduplicator


class FakePartition(NamedTuple):
    topic: str
    partition: int


def test_raw_collector_event_flows_through_features_graph_and_mitre():
    state = SecurityState(host_id="pipeline-test")
    state.events = []
    state.graph = state.graph.__class__(state.host_id)
    state.mitre_matches = []
    state.pending_actions = []
    metrics = PipelineMetrics()

    event = {
        "time": "2026-10-22T10:00:00Z",
        "host_id": "pipeline-test",
        "pid": 42,
        "tid": 42,
        "ppid": 1,
        "uid": 1000,
        "comm": "sample",
        "syscall": "mprotect",
        "category": "memory",
        "args": {"addr": 4096, "length": 4096, "prot_flags": 7},
        "return_code": 0,
    }

    enriched = process_kafka_event(event, state, FeatureExtractor(), metrics=metrics)

    assert enriched["features"]["rwx_mprotect_flag"] is True
    assert state.events[-1]["syscall"] == "mprotect"
    assert any(data.get("type") == "MemoryRegion" for _, data in state.graph.g.nodes(data=True))
    assert metrics.snapshot()["events_per_sec"] > 0


def test_process_kafka_event_maps_ptrace_and_exposes_experimental_prediction():
    class StubPredictor:
        def predict(self, _features):
            return "CredentialTheft", 0.77

    state = SecurityState(host_id="pipeline-test")
    state.events = []
    state.graph = state.graph.__class__(state.host_id)
    state.mitre_matches = []
    state.pending_actions = []

    process_kafka_event(
        {"pid": 42, "comm": "sample", "syscall": "ptrace",
         "args": {"target_pid": 99, "ptrace_request": 6}},
        state, FeatureExtractor(), predictor=StubPredictor(),
    )

    assert any(match.technique.technique_id == "T1055" for match in state.mitre_matches)
    assert state.intent_prediction == {
        "label": "CredentialTheft", "confidence": 0.77, "experimental": True
    }


def test_consumer_lag_reports_unfetched_partition_records():
    class FakeConsumer:
        def assignment(self):
            return {"partition-0", "partition-1"}

        def end_offsets(self, partitions):
            return {"partition-0": 20, "partition-1": 7}

        def position(self, partition):
            return {"partition-0": 14, "partition-1": 9}[partition]

    assert consumer_lag(FakeConsumer()) == 6


def test_replaying_same_batch_keeps_graph_risk_and_features_idempotent():
    state = SecurityState(host_id="replay-test")
    state.events = []
    state.graph = state.graph.__class__(state.host_id)
    state._seen_event_ids.clear()
    state.mitre_matches = []
    state.pending_actions = []
    extractor = FeatureExtractor()
    metrics = PipelineMetrics()
    batch = [
        {
            "event_id": "stable-1", "time": "2026-10-22T10:00:00Z",
            "host_id": "replay-test", "pid": 42, "ppid": 1,
            "comm": "sample", "syscall": "mprotect", "category": "memory",
            "args": {"addr": 4096, "length": 4096, "prot_flags": 7},
        },
        {
            "event_id": "stable-2", "time": "2026-10-22T10:00:01Z",
            "host_id": "replay-test", "pid": 42, "ppid": 1,
            "comm": "sample", "syscall": "ptrace", "category": "process",
            "args": {"target_pid": 99, "ptrace_request": 6},
        },
    ]

    for event in batch:
        process_kafka_event(event, state, extractor, metrics=metrics)
    graph_before = (
        sorted((str(node), sorted(data.items())) for node, data in state.graph.g.nodes(data=True)),
        sorted((str(a), str(b), sorted(data.items())) for a, b, data in state.graph.g.edges(data=True)),
    )
    risk_before = {node: data.get("risk", 0.0) for node, data in state.graph.g.nodes(data=True)}
    feature_count = sum(len(window.syscall_times) for window in extractor.windows.values())
    event_count = len(state.events)
    event_rate_count = len(metrics._events)

    restarted_extractor = FeatureExtractor()  # Simulate restarting the consumer worker.
    for event in batch:
        process_kafka_event(event, state, restarted_extractor, metrics=metrics)

    graph_after = (
        sorted((str(node), sorted(data.items())) for node, data in state.graph.g.nodes(data=True)),
        sorted((str(a), str(b), sorted(data.items())) for a, b, data in state.graph.g.edges(data=True)),
    )
    assert graph_after == graph_before
    assert {node: data.get("risk", 0.0) for node, data in state.graph.g.nodes(data=True)} == risk_before
    assert sum(len(window.syscall_times) for window in extractor.windows.values()) == feature_count
    assert sum(len(window.syscall_times) for window in restarted_extractor.windows.values()) == 0
    assert len(state.events) == event_count
    assert len(metrics._events) == event_rate_count


def test_schema_validation_derives_stable_id_and_rejects_invalid_or_oversized():
    raw = json.dumps({
        "time": "2026-10-22T10:00:00Z", "host_id": "schema-test", "pid": 42,
        "comm": "sample", "syscall": "ptrace", "category": "process",
        "args": {"target_pid": 99},
    }).encode()
    first = decode_and_validate_event(raw)
    second = decode_and_validate_event(raw)
    assert first["event_id"] == second["event_id"]
    assert first["event_id"]

    with pytest.raises(InvalidTelemetry, match="schema_validation"):
        decode_and_validate_event(raw.replace(b"ptrace", b"not-a-syscall"))
    with pytest.raises(InvalidTelemetry, match="oversized"):
        decode_and_validate_event(raw, max_bytes=10)


def test_event_hmac_accepts_valid_signature_and_rejects_unsigned_or_tampered(monkeypatch):
    secret = "event-signing-test-secret-with-32-bytes-min"
    monkeypatch.setenv("AIVA_KAFKA_EVENT_HMAC_SECRET", secret)
    event = {
        "event_id": "hmac-test-id", "time": datetime.now(timezone.utc).isoformat(),
        "host_id": "hmac-test", "pid": 42,
        "comm": "<script>", "syscall": "execve", "category": "process", "args": {},
    }
    canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    event["signature"] = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    raw = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode()
    assert decode_and_validate_event(raw)["comm"] == "<script>"
    unsigned = dict(event)
    unsigned.pop("signature")
    with pytest.raises(InvalidTelemetry, match="unsigned_event"):
        decode_and_validate_event(json.dumps(unsigned).encode())
    event["comm"] = "tampered"
    with pytest.raises(InvalidTelemetry, match="invalid_signature"):
        decode_and_validate_event(json.dumps(event).encode())

    old = dict(event)
    old["time"] = "2000-01-01T00:00:00Z"
    canonical = json.dumps({k: v for k, v in old.items() if k != "signature"},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    old["signature"] = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    with pytest.raises(InvalidTelemetry, match="timestamp_out_of_window"):
        decode_and_validate_event(json.dumps(old).encode())


def test_dead_letter_preserves_raw_payload_and_source_offset():
    class Future:
        def get(self, timeout):
            assert timeout == 3

    class Producer:
        sent = None

        def send(self, topic, key, value):
            self.sent = (topic, key, json.loads(value))
            return Future()

    class Message:
        topic = "raw.events"
        partition = 2
        offset = 18
        key = b"host"

    producer = Producer()
    raw = b"not-json"
    dead_letter(producer, Message(), "invalid_json", raw)
    assert producer.sent[0] == "raw.events.dlq"
    assert producer.sent[1] == b"host"
    assert producer.sent[2]["source_offset"] == 18
    assert producer.sent[2]["original_base64"] == "bm90LWpzb24="


def test_invalid_event_is_dead_lettered_before_its_offset_is_committed():
    class Future:
        def __init__(self, producer):
            self.producer = producer

        def get(self, timeout):
            assert timeout == 3
            self.producer.acknowledged = True

    class Producer:
        acknowledged = False

        def send(self, _topic, **_kwargs):
            return Future(self)

    class Consumer:
        committed = None

        def commit(self, offsets):
            assert producer.acknowledged
            self.committed = offsets

    class Message:
        topic = "raw.events"
        partition = 0
        key = b"host"

        def __init__(self, offset, value):
            self.offset = offset
            self.value = value

    partition = FakePartition("raw.events", 0)
    records = {partition: [Message(4, b"not-json")]}
    producer = Producer()
    consumer = Consumer()
    state = SecurityState(host_id="dlq-test")
    state.events = []
    state.graph = state.graph.__class__(state.host_id)
    state._seen_event_ids.clear()
    state.mitre_matches = []
    state.pending_actions = []
    metrics = PipelineMetrics()

    safe_offsets, retry_offsets = asyncio.run(process_polled_records(
        records, producer, state, FeatureExtractor(), metrics,
    ))
    commit_processed_offsets(consumer, safe_offsets)

    assert retry_offsets == {}
    assert consumer.committed[partition].offset == 5
    assert metrics.snapshot()["dead_lettered_events"] == 1


def test_failed_dlq_publish_does_not_advance_offset_and_metrics_are_aggregated():
    class FailedFuture:
        def get(self, timeout):
            raise TimeoutError("DLQ unavailable")

    class Producer:
        def send(self, *_args, **_kwargs):
            return FailedFuture()

    class Message:
        topic = "raw.events"
        partition = 0
        offset = 8
        key = b"host"
        value = b"bad"

    partition = FakePartition("raw.events", 0)
    state = SecurityState(host_id="dlq-retry")
    state.events = []
    state.graph = state.graph.__class__(state.host_id)
    state._seen_event_ids.clear()
    state.mitre_matches = []
    state.pending_actions = []
    metrics = PipelineMetrics()
    safe_offsets, retry_offsets = asyncio.run(process_polled_records(
        {partition: [Message()]}, Producer(), state, FeatureExtractor(), metrics,
    ))

    assert safe_offsets == {}
    assert retry_offsets[partition] == 8
    assert metrics.snapshot()["dead_letter_failures"] == 1
    metrics.set_collector_metrics({
        "queue_full_drops": 7, "dropped_events": 9, "kernel_ringbuf_lost": 3,
    })
    snapshot = metrics.snapshot()
    assert snapshot["queue_full_drops"] == 7
    assert snapshot["collector_dropped_events"] == 9
    assert snapshot["kernel_ringbuf_lost"] == 3


def test_event_deduplicator_is_bounded_and_ttl_lru():
    dedup = EventDeduplicator(max_entries=2, ttl_seconds=3600)
    dedup.remember("one")
    dedup.remember("two")
    assert dedup.contains("one")  # Touch one, making two least-recently-used.
    dedup.remember("three")
    assert len(dedup) == 2
    assert not dedup.contains("two")
    assert dedup.contains("one")
