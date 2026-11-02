# Kafka Topic Design

| Topic | Partitions | Key | Retention | Producer | Consumer(s) |
|---|---|---|---|---|---|
| `raw.events` | 12 | `host_id` | 3 days | eBPF collector | feature-extraction, event-persister |
| `raw.network` | 6 | `host_id` | 3 days | planned network sensor | feature-extraction |
| `enriched.events` | 12 | `host_id` | 14 days | feature-extraction | graph-engine, event-persister |
| `graph.updates` | 6 | `host_id` | 14 days | graph-engine | intent-prediction, dashboard (via WS bridge) |
| `predictions` | 3 | `host_id` | 90 days | intent-prediction | explainability, alerting, event-persister |
| `alerts` | 3 | `host_id` | 180 days | alerting service | response-engine, dashboard |
| `responses.audit` | 1 | `host_id` | indefinite (compliance) | response-engine | event-persister |

The live API can consume `raw.events` directly when `COLLECTOR_MODE=kafka`.
It processes bounded polls (`AIVA_KAFKA_MAX_POLL_RECORDS`, default 100),
enriches with the Python feature extractor, and updates the in-memory graph,
MITRE matches, narrative, and policy decisions. Offsets are committed after
each poll batch, so delivery is at least once and the last batch can replay
after a crash. Slow processing naturally leaves more records in Kafka; there
is no intermediate unbounded in-memory queue. API health reports recent event
rate, broker backlog estimate, and invalid/failed event count. The backlog
estimate excludes records already fetched into the current batch.

`streaming/schemas/event.schema.json` documents the JSON value emitted by the
Go collector. Command names and syscall arguments are untrusted telemetry.
`COLLECTOR_MODE=psutil` remains the default fallback for local development.
The current Go collector does not attach the network sensor; network-based
MITRE detections therefore do not fire in Kafka mode yet.

Partition count on `raw.events`/`enriched.events` is set high (12) because
that's the highest-volume topic and consumer parallelism for feature
extraction scales with partition count. `host_id` as key guarantees
per-host event ordering, which the graph engine depends on (it builds
graphs incrementally and assumes causally-ordered arrival per host).

## Kafka security and ACLs

Set `AIVA_KAFKA_SECURITY_PROTOCOL=SSL` for TLS, or `SASL_SSL` for TLS plus
`AIVA_KAFKA_SASL_MECHANISM` (`PLAIN`, `SCRAM-SHA-256`, or `SCRAM-SHA-512`),
username, password, and the broker CA path. Client certificate and key paths are
optional when the broker requires mutual TLS. The collector uses matching
`AIVA_`-prefixed variables. SASL without TLS is deliberately rejected. The local
Compose Kafka listener is plaintext for development only; do not expose it beyond
localhost.

Provision broker ACLs with least privilege: the collector principal gets
`WRITE` and `DESCRIBE` on `raw.events` and `collector.metrics`; the API principal
gets `READ` and `DESCRIBE` on those topics plus `raw.events.dlq`, and `READ` on
the consumer group configured by `AIVA_KAFKA_GROUP_ID`. The API also needs
`WRITE` and `DESCRIBE` on `raw.events.dlq` to quarantine malformed messages.
Do not grant either principal cluster-wide topic administration. The collector
can optionally sign events with `AIVA_KAFKA_EVENT_HMAC_SECRET`; configure the
same high-entropy secret on the API to require valid signatures. With signing
enabled, unsigned and invalidly signed events are routed to the DLQ.

`responses.audit` retention is indefinite because containment actions are
the platform's most sensitive audit surface — never subject to Kafka's
normal retention/compaction cleanup; also mirrored into Postgres
`responses` table for durable, queryable storage.
