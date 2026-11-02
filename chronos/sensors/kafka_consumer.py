"""Kafka source for the live API pipeline.

Kafka offsets are committed only after a bounded poll batch has been handled.
This gives at-least-once delivery across API restarts; consumers should expect
to see the last batch again after a crash.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
from concurrent.futures import ThreadPoolExecutor
import json
import logging
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from ai.feature_extraction.extractor import FeatureExtractor
from chronos.config.settings import get_settings
from chronos.sensors.metrics import PipelineMetrics
from chronos.sensors.event_identity import stable_event_id

logger = logging.getLogger(__name__)
EVENT_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "streaming/schemas/event.schema.json"


class InvalidTelemetry(ValueError):
    """A Kafka value that is oversized, not JSON, or fails its schema."""


def kafka_security_config(settings) -> dict[str, Any]:
    config: dict[str, Any] = {"security_protocol": settings.KAFKA_SECURITY_PROTOCOL}
    if settings.KAFKA_SECURITY_PROTOCOL == "SASL_SSL":
        config.update({
            "sasl_mechanism": settings.KAFKA_SASL_MECHANISM,
            "sasl_plain_username": settings.KAFKA_SASL_USERNAME,
            "sasl_plain_password": settings.KAFKA_SASL_PASSWORD,
        })
    if settings.KAFKA_SECURITY_PROTOCOL in {"SSL", "SASL_SSL"}:
        if settings.KAFKA_SSL_CA_FILE:
            config["ssl_cafile"] = settings.KAFKA_SSL_CA_FILE
        if settings.KAFKA_SSL_CERT_FILE:
            config["ssl_certfile"] = settings.KAFKA_SSL_CERT_FILE
        if settings.KAFKA_SSL_KEY_FILE:
            config["ssl_keyfile"] = settings.KAFKA_SSL_KEY_FILE
    if settings.KAFKA_SECURITY_PROTOCOL not in {"PLAINTEXT", "SSL", "SASL_SSL"}:
        raise ValueError("AIVA_KAFKA_SECURITY_PROTOCOL must be PLAINTEXT, SSL, or SASL_SSL")
    if settings.KAFKA_SECURITY_PROTOCOL == "SASL_SSL" and not (
        settings.KAFKA_SASL_MECHANISM and settings.KAFKA_SASL_USERNAME and settings.KAFKA_SASL_PASSWORD
    ):
        raise ValueError("Kafka SASL_SSL requires mechanism, username, and password")
    return config


@lru_cache(maxsize=1)
def _event_validator():
    from jsonschema import Draft7Validator, FormatChecker

    schema = json.loads(EVENT_SCHEMA_PATH.read_text(encoding="utf-8"))
    return Draft7Validator(schema, format_checker=FormatChecker())


def decode_and_validate_event(payload: bytes, max_bytes: int | None = None,
                             settings=None) -> dict[str, Any]:
    """Decode untrusted bytes, derive identity, and validate against the repo schema."""
    settings = settings or get_settings()
    limit = settings.KAFKA_MAX_EVENT_BYTES if max_bytes is None else max_bytes
    if len(payload) > limit:
        raise InvalidTelemetry("oversized")
    try:
        event = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidTelemetry("invalid_json") from exc
    if not isinstance(event, dict):
        raise InvalidTelemetry("invalid_shape")

    signing_secret = settings.KAFKA_EVENT_HMAC_SECRET
    if signing_secret:
        signature = event.get("signature")
        if not isinstance(signature, str):
            raise InvalidTelemetry("unsigned_event")
        signed_payload = {key: value for key, value in event.items() if key != "signature"}
        canonical = json.dumps(signed_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        candidates = [signing_secret]
        if settings.KAFKA_EVENT_HMAC_OLD_SECRET:
            candidates.append(settings.KAFKA_EVENT_HMAC_OLD_SECRET)
        valid = any(hmac.compare_digest(
            signature, hmac.new(key.encode(), canonical.encode(), hashlib.sha256).hexdigest()
        ) for key in candidates)
        if not valid:
            raise InvalidTelemetry("invalid_signature")
        try:
            observed = datetime.fromisoformat(str(event["time"]).replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - observed.astimezone(timezone.utc)).total_seconds()
        except (KeyError, TypeError, ValueError) as exc:
            raise InvalidTelemetry("invalid_signed_timestamp") from exc
        if abs(age) > settings.KAFKA_EVENT_MAX_AGE_SECONDS:
            raise InvalidTelemetry("signed_timestamp_out_of_window")

    event_id = stable_event_id(event)
    event["event_id"] = event_id
    if not event.get("time"):
        event["time"] = datetime.now(timezone.utc).isoformat()
    try:
        _event_validator().validate(event)
    except Exception as exc:
        # Do not copy attacker-controlled property values into logs or DLQ metadata.
        raise InvalidTelemetry("schema_validation") from exc
    return event


def dead_letter(producer: Any, message: Any, reason: str, raw_value: bytes,
                settings=None) -> None:
    """Send the original Kafka bytes to DLQ as base64, with bounded metadata."""
    envelope = {
        "reason": reason,
        "source_topic": message.topic,
        "source_partition": message.partition,
        "source_offset": message.offset,
        "received_at": datetime.now(timezone.utc).isoformat(),
        "original_base64": base64.b64encode(raw_value).decode("ascii"),
    }
    settings = settings or get_settings()
    future = producer.send(
        settings.KAFKA_DLQ_TOPIC,
        key=message.key,
        value=json.dumps(envelope, separators=(",", ":")).encode("utf-8"),
    )
    future.get(timeout=3)


async def process_polled_records(
    records: dict,
    producer: Any,
    state: Any,
    extractor: FeatureExtractor,
    metrics: PipelineMetrics,
    predictor: Any = None,
    store: Any = None,
    settings=None,
) -> tuple[dict, dict]:
    """Handle a Kafka poll and return safe commit offsets and DLQ retry offsets.

    An invalid raw event advances its offset only after its DLQ send is
    acknowledged. If DLQ publication fails, later records on that partition
    are left untouched so committing cannot skip the failed record.
    """
    safe_offsets: dict[Any, int] = {}
    retry_offsets: dict[Any, int] = {}
    settings = settings or get_settings()

    for partition, messages in records.items():
        next_offset: int | None = None
        for message in messages:
            if message.topic == settings.KAFKA_METRICS_TOPIC:
                try:
                    if len(message.value or b"") > settings.KAFKA_MAX_EVENT_BYTES:
                        raise ValueError("oversized metrics message")
                    metric = json.loads((message.value or b"").decode("utf-8"))
                    if not isinstance(metric, dict) or metric.get("type") != "collector_metrics":
                        raise ValueError("invalid collector metric")
                    metrics.set_collector_metrics(metric)
                except Exception:
                    metrics.event_dropped()
                    logger.warning("invalid collector metrics message ignored")
                next_offset = message.offset + 1
                continue

            raw_value = message.value or b""
            reason = None
            try:
                event = decode_and_validate_event(raw_value, settings=settings)
                if store and await store.has_event(event["event_id"]):
                    next_offset = message.offset + 1
                    continue
                process_kafka_event(event, state, extractor, predictor, metrics)
                if store:
                    await store.persist_event_snapshot(event, state)
            except InvalidTelemetry as exc:
                metrics.invalid_event()
                reason = str(exc)
            except Exception:
                metrics.event_dropped()
                logger.exception("Kafka event could not be durably ingested; leaving offset for retry")
                retry_offsets[partition] = message.offset
                break

            if reason is not None:
                try:
                    # KafkaProducer.send enqueues synchronously and Future.get has
                    # a strict timeout. Keep the acknowledgement and offset gate
                    # in this worker's control flow so a successful DLQ write is
                    # always observed before any partition offset can advance.
                    dead_letter(producer, message, reason, raw_value, settings=settings)
                    metrics.dead_lettered()
                except Exception:
                    metrics.dead_letter_failed()
                    logger.exception("failed to publish Kafka event to DLQ")
                    retry_offsets[partition] = message.offset
                    break
            next_offset = message.offset + 1

        if next_offset is not None:
            safe_offsets[partition] = next_offset
    return safe_offsets, retry_offsets


def commit_processed_offsets(consumer: Any, offsets: dict) -> None:
    """Commit only the successfully processed prefix of each Kafka partition."""
    if not offsets:
        return
    try:
        from kafka.structs import OffsetAndMetadata
    except ImportError:  # Allows isolated unit tests without the optional Kafka extra.
        OffsetAndMetadata = lambda offset, metadata: SimpleNamespace(offset=offset, metadata=metadata)

    consumer.commit(offsets={
        partition: OffsetAndMetadata(offset, "")
        for partition, offset in offsets.items()
    })


def consumer_lag(consumer: Any) -> int:
    """Return an estimate of unconsumed records for the assigned partitions."""
    partitions = consumer.assignment()
    if not partitions:
        return 0
    ends = consumer.end_offsets(partitions)
    return sum(max(0, end - (consumer.position(partition) or 0))
               for partition, end in ends.items())


def _intent_features(state: Any, features: dict[str, Any]) -> dict[str, float]:
    nodes = state.graph.g
    recent_events = state.events
    return {
        "max_node_risk": max((d.get("risk", 0.0) for _, d in nodes.nodes(data=True)), default=0.0),
        "mean_node_risk": (sum(d.get("risk", 0.0) for _, d in nodes.nodes(data=True)) / nodes.number_of_nodes()
                           if nodes.number_of_nodes() else 0.0),
        "injects_edge_count": sum(1 for _, _, d in nodes.edges(data=True) if d.get("relation") == "injects"),
        "rwx_mprotect_count": sum(1 for e in recent_events if e.get("features", {}).get("rwx_mprotect_flag")),
        "credential_file_access_count": sum(
            1 for e in recent_events if any(path in str(e.get("args", {}).get("filename", ""))
                                              for path in ("/etc/shadow", "/etc/passwd", "/etc/gshadow"))
        ),
        "file_write_bytes_rate": float(features.get("file_modification_rate_bps", 0.0)),
        "distinct_outbound_targets": float(features.get("network_burst_score", 0.0)),
        "process_lifespan_s": float(features.get("process_lifespan_s", 0.0)),
        "syscall_rate_overall": float(features.get("syscall_frequency", {}).get("overall", 0.0)),
        "child_process_count": float(sum(1 for _, _, d in nodes.edges(data=True) if d.get("relation") == "creates")),
    }


def process_kafka_event(
    event: dict[str, Any], state: Any, extractor: FeatureExtractor,
    predictor: Any = None, metrics: PipelineMetrics | None = None,
) -> dict[str, Any]:
    """Normalize and run one raw collector event through the in-process pipeline."""
    if not isinstance(event, dict):
        raise ValueError("event must be a JSON object")
    normalized = dict(event)
    normalized["host_id"] = str(normalized.get("host_id") or state.host_id)
    normalized.setdefault("syscall", normalized.get("event_type", "unknown"))
    normalized.setdefault("args", {})
    normalized.setdefault("comm", "unknown")
    normalized["event_id"] = stable_event_id(normalized)
    if not normalized.get("time"):
        normalized["time"] = normalized.get("timestamp") or datetime.now(timezone.utc).isoformat()
    if not isinstance(normalized.get("pid"), int):
        raise ValueError("event pid must be an integer")
    if not isinstance(normalized["args"], dict):
        raise ValueError("event args must be an object")

    # Check the state-level bounded cache before feature extraction so a
    # restarted consumer worker cannot rebuild feature windows from replays.
    if state._seen_event_ids.contains(normalized["event_id"]):
        for existing in reversed(state.events):
            if existing.get("event_id") == normalized["event_id"]:
                return dict(existing)
        return normalized

    enriched = extractor.process_event(normalized)
    accepted = state.add_event(enriched)
    if metrics and accepted:
        metrics.event_processed()

    # Research prototype: prediction is informational, not a policy input.
    if predictor is not None and accepted:
        try:
            prediction, confidence = predictor.predict(
                _intent_features(state, enriched["features"])
            )
            state.intent_prediction = {
                "label": prediction,
                "confidence": confidence,
                "experimental": True,
            }
            state.events[-1]["intent_prediction"] = state.intent_prediction
        except Exception:
            logger.exception("experimental intent prediction failed")
    return enriched


async def kafka_collector_worker(metrics: PipelineMetrics, store=None, settings=None) -> None:
    """Read raw.events, enrich each event, and update the same state as psutil."""
    from chronos.api.state import manager
    try:
        from kafka import KafkaConsumer, KafkaProducer
    except ImportError:
        logger.exception("COLLECTOR_MODE=kafka requires kafka-python")
        return

    consumer = None
    producer = None
    consumer_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="kafka-consumer")
    loop = asyncio.get_running_loop()

    async def consumer_call(function, *args, **kwargs):
        from functools import partial
        return await loop.run_in_executor(consumer_executor, partial(function, *args, **kwargs))

    settings = settings or get_settings()
    extractor = FeatureExtractor()
    predictor = None
    if settings.ENABLE_EXPERIMENTAL_INTENT_PREDICTION:
        try:
            from chronos.research.intent_predictor import IntentPredictor
            predictor = IntentPredictor.load_default()
            if not predictor.is_fitted:
                logger.warning("experimental intent prediction enabled but no trained model is available")
                predictor = None
        except Exception:
            logger.exception("could not load experimental intent model; continuing without predictions")

    try:
        while consumer is None or producer is None:
            try:
                brokers = [broker.strip() for broker in settings.KAFKA_BOOTSTRAP_SERVERS.split(",")
                           if broker.strip()]
                if consumer is None:
                    consumer = await consumer_call(
                        KafkaConsumer,
                        settings.KAFKA_TOPIC,
                        settings.KAFKA_METRICS_TOPIC,
                        bootstrap_servers=brokers,
                        **kafka_security_config(settings),
                        group_id=settings.KAFKA_GROUP_ID,
                        enable_auto_commit=False,
                        auto_offset_reset="latest",
                        max_poll_records=max(1, settings.KAFKA_MAX_POLL_RECORDS),
                    )
                producer = await asyncio.to_thread(
                    KafkaProducer,
                    bootstrap_servers=brokers,
                    **kafka_security_config(settings),
                    max_block_ms=1000,
                    request_timeout_ms=2000,
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Kafka source not ready; retrying connection")
                if consumer is not None:
                    await consumer_call(consumer.close)
                consumer = None
                producer = None
                await asyncio.sleep(2)
        logger.info("Kafka consumer connected topics=%s,%s brokers=%s", settings.KAFKA_TOPIC,
                    settings.KAFKA_METRICS_TOPIC,
                    settings.KAFKA_BOOTSTRAP_SERVERS)

        while True:
            records = await consumer_call(consumer.poll, timeout_ms=1000,
                                          max_records=max(1, settings.KAFKA_MAX_POLL_RECORDS))
            metrics.set_consumer_connected(True)
            metrics.set_consumer_lag(await consumer_call(consumer_lag, consumer))
            safe_offsets, retry_offsets = await process_polled_records(
                records, producer, manager.live_state, extractor, metrics, predictor, store, settings,
            )
            if safe_offsets:
                await consumer_call(commit_processed_offsets, consumer, safe_offsets)
            for partition, offset in retry_offsets.items():
                await consumer_call(consumer.seek, partition, offset)
    except asyncio.CancelledError:
        raise
    except Exception:
        metrics.set_consumer_connected(False)
        logger.exception("Kafka ingestion worker stopped")
    finally:
        metrics.set_consumer_connected(False)
        if consumer is not None:
            await consumer_call(consumer.close)
        if producer is not None:
            await asyncio.to_thread(producer.close, timeout=3)
        consumer_executor.shutdown(wait=False, cancel_futures=True)
