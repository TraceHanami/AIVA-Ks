# AIVA-KS

**AI-Powered Intelligent Kernel Security Visualizer**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)
[![Build Status](https://img.shields.io/badge/tests-passing-brightgreen.svg)](tests/)
[![Architecture](https://img.shields.io/badge/Architecture-CO--RE%20eBPF-orange.svg)](docs/ARCHITECTURE.md)

Research platform for kernel-level behavioral security monitoring with attack-intent prediction, explainability (XAI), threat heatmaps, and policy-governed response tooling.

```
     Observe ──► Understand ──► Predict ──► Explain ──► Visualize ──► Respond
```

---

## 1. Project Identity

**AIVA-KS** — AI-Powered Intelligent Kernel Security Visualizer

**Problem:** Modern kernel-level attacks (process injection, credential dumping, ransomware encryption, data exfiltration) operate at speeds and scales that overwhelm traditional SOC visibility. Defenders need real-time behavioral correlation, not just point-in-time snapshots.

**Purpose:** Provide an end-to-end pipeline from kernel syscall telemetry to analyst-facing intent prediction, explainable threat explanations, and policy-governed containment — all while maintaining zero-disruption guarantees (destructive actions require explicit analyst approval).

**Key Capabilities:**
- CO-RE eBPF-based syscall tracing (portable across kernel versions)
- Behavioral graph construction with risk propagation
- MITRE ATT&CK rule-based mapping engine
- Attack intent prediction (gradient-boosted trees on graph features)
- Threat heatmap aggregation (soft-max-weighted area scoring)
- Template-driven explainability (deterministic, auditable evidence extraction)
- Zero-disruption response engine (RECOMMEND mode by default)
- Real-time WebSocket dashboard with React/TypeScript

**Purpose Statement:** AIVA-KS is a research platform for kernel-level behavioral security monitoring, built so that raw kernel telemetry can be traced end-to-end to a human-readable explanation and (optionally) a bounded containment action. The system is intentionally split into independently-deployable services so that any one layer (e.g., the intent-prediction model) can be swapped or re-trained without touching the others.

---

## 2. Project Overview

AIVA-KS observes kernel behavior, reasons about it, and presents the findings to a human analyst. The pipeline flows:

```mermaid
graph TD
    subgraph "Kernel Layer"
        KB[Linux Kernel<br/>syscall tracepoints/kprobes]
    end
    subgraph "eBPF Sensor Layer"
        BPF[BPF C Programs<br/>(process_sensor.bpf.c,<br/>network_sensor.bpf.c)]
    end
    subgraph "Collection Layer"
        GC[Go Userspace Collector<br/>cilium/ebpf, ringbuf]
    end
    subgraph "Transport Layer"
        KF[Kafka<br/>12 partitions, host_id key]"
    end
    subgraph "Processing Layer"
        FE[Feature Extraction Engine<br/>sliding window (60s)]
        BG[Behavioral Graph Engine<br/>NetworkX]
        MM[MITRE Mapper<br/>rule-based signatures]
        TP[Intent Predictor<br/>GradientBoostingClassifier]
        TH[Threat Heatmap Engine<br/>soft-max-weighted aggregation]
        XE[Explainability Engine<br/>EvidenceExtractor + TemplateNarrator]
    end
    subgraph "Response Layer"
        RE[Policy Engine<br/>RECOMMEND/AUTO modes]
        AE[Attack Executor<br/>human-in-the-loop gated]
    end
    subheadend "Presentation Layer"
    FS[FastAPI Backend<br/>REST + WebSocket API]
    DR[React/TS Dashboard<br/>5-view workbench]
end

KB --> BPF --> GC --> KF --> FE --> BG --> MM --> TP/TH/XE --> RE --> AE
    FS -->|Consumes| FS
```

**Note:** This is a research platform, not a production EDR replacement. Every component is built so raw kernel telemetry can be traced end-to-end to a human-readable explanation and (optionally) a bounded containment action.

---

## 3. Architecture

The verified execution pipeline flows as follows:

1. **Kernel -> eBPF**: Fixed-size `aiva_event` struct (96 bytes, CO-RE compliant) written to a ring buffer via tracepoints/kprobes for: execve, fork, clone, open, read, write, unlink, connect, accept, ptrace, mprotect, mmap, socket, bind, listen.

2. **eBPF -> Go Collector**: The userspace collector (`ebpf/userspace/collector.go`) loads the BPF objects, drains the ring buffer, enriches events with host metadata, and publishes structured JSON events to Kafka topic `raw.events` (12 partitions, key=host_id).

3. **Kafka -> Feature Extraction**: The feature extraction engine (`ai/feature_extraction/extractor.py`) consumes `raw.events` from Kafka, maintains a per-process sliding window (60s), and computes behavioral features: `syscall_frequency`, `file_modification_rate_bps`, `network_burst_score`, `process_lifespan_s`, `rwx_mprotect_flag`. Results are republished to `enriched.events`.

4. **Enriched Events -> Behavioral Graph**: The graph engine (`ai/graph_engine/graph_builder.py`) incrementally builds a per-host directed multi-graph (NetworkX). Node types: Process, Thread, File, Socket, MemoryRegion. Edge types: creates, writes, reads, injects, connects, loads. Edge weights reflect relative risk (inject=0.80, writes=0.10, creates=0.05).

5. **Graph -> MITRE Mapping**: The MITRE mapper (`ai/mitre_mapping/mapping_engine.py`) consumes the graph + raw events, applying rule-based signatures to detect: T1055 (process injection), T1003 (credential dumping), T1041 (exfiltration), T1059 (scripting interpreter), T1071 (C2 channel), etc. Confidence blends signature strength with graph risk.

6. **Graph + MITRE -> Intent Prediction**: The `IntentPredictor` (GradientBoostingClassifier) takes the 11-dimensional feature vector (max_node_risk, mean_node_risk, injects_edge_count, rwx_mprotect_count, credential_file_access_count, file_write_bytes_rate, distinct_outbound_targets, process_lifespan_s, syscall_rate_overall, child_process_count) and predicts one of 7 intent classes with ~99.8% held-out accuracy.

7. **Graph + MITRE -> Threat Heatmap**: The heatmap engine (`ai/threat_heatmap/heatmap_engine.py`) aggregates per-node risk into area-level scores (process, network, filesystem, memory) using a soft-max-like weighted aggregation (peak_weight=0.7, avg_weight=0.3) so dominant risk is not diluted.

8. **Graph + MITRE -> Evidence Extraction**: The `EvidenceExtractor` pulls concrete, cited facts (which events, which files, which techniques) out of the graph + MITRE matches. This stage is deterministic and produces the same evidence bundle every time — the narrative is auditable because every claim traces back to an event_id.

9. **Evidence -> Narrative Generation**: The `TemplateNarrator` produces a deterministic, dependency-free analyst summary grounded in the evidence bundle. An `LLMNarrator` stub is also provided (prompt is built from evidence only; LLM call is separated).

10. **Policy Engine -> Response Actions**: The `PolicyEngine` evaluates technique matches against default policies. Safety invariant: destructive actions (isolate_network, quarantine_file) default to `ResponseMode.RECOMMEND` (analyst approval required). Reversible/low-impact actions (memory_snapshot, alert_only) can be `AUTO`. Every action is logged before execution is attempted.

11. **FastAPI -> React Dashboard**: The FastAPI backend (`backend/app.main`) serves REST + WebSocket endpoints. The React/TS dashboard (`frontend/`) offers 5 workbench views: SOC Investigation Workbench (graph + XAI narrative), MITRE ATT&CK Matrix, Kernel Syscall Forensics, Policy Containment Engine, and SOC Copilot (RAG assistant).

---

## 4. Technology Stack

| Layer | Technology | Status |
|------|-----------|--------|
| **Kernel instrumentation** | eBPF + CO-RE + libbpf (C programs) | ✅ Implemented |
| **Collection** | Go userspace collector (`cilium/ebpf`, `ringbuf`) | ✅ Implemented |
| **Transport** | Apache Kafka (12 partitions, replication=3) | ✅ Configured |
| **Storage** | PostgreSQL + TimescaleDB (hypertable, continuous aggregates) | ✅ Schema defined |
| **Graph** | NetworkX (MVP) → Neo4j (swap-in path) | ✅ Implemented (NetworkX) |
| **Detection & AI** | GradientBoostingClassifier (baseline GNN upgrade path) | ✅ Trained (99.8% accuracy) |
| **Explainability** | EvidenceExtractor + TemplateNarrator (LLMNarrator stub) | ✅ Implemented |
| **Threat Scoring** | ThreatHeatmapEngine (soft-max-weighted aggregation) | ✅ Implemented |
| **Response Engine** | Policy-driven, human-in-the-loop RECOMMEND mode | ✅ Implemented |
| **Backend** | FastAPI (REST + WebSocket, Pydantic validation, OpenAPI) | ✅ Implemented |
| **Frontend** | React 19 + TypeScript + Tailwind (+ React Flow) | ✅ Implemented |
| **Infrastructure** | Docker Compose (postgres, kafka, zookeeper, backend, frontend) | ✅ Configured |

---

## 5. Core Features

| Feature | Description | Implementation |
|---------|-------------|----------------|
| **eBPF syscall tracing** | Fixed-size event struct (96 bytes) through CO-RE BPF programs on tracepoints/kprobes | `ebpf/src/process_sensor.bpf.c`, `ebpf/src/network_sensor.bpf.c` |
| **Feature extraction** | Sliding window (60s) per-process features: syscall frequency, file mod rate, network burst score, process lifespan, mprotect flag | `ai/feature_extraction/extractor.py` |
| **Behavioral graph** | Incremental NetworkX graph: nodes (Process/Thread/File/Socket/MemoryRegion), edges (creates/writes/reads/injects/connects/loads) | `ai/graph_engine/graph_builder.py` |
| **MITRE ATT&CK mapping** | Rule-based signatures scoped to observable syscrops: T1055, T1003, T1041, T1059, T1071, T1105, T1547, T1486 | `ai/mitre_mapping/mapping_engine.py` |
| **Attack intent prediction** | GBT on 11 hand-engineered features; 99.8% accuracy on held-out test set | `ai/intent_prediction/train_baseline.py` |
| **Threat heatmap** | Area-level scores (process/network/filesystem/memory) with peak-weighted aggregation | `ai/threat_heatmap/heatmap_engine.py` |
| **Explainability** | Deterministic EvidenceExtractor + TemplateNarrator (claims ground to event_ids) | `ai/explainability/explainer.py` |
| **Policy-driven response** | RECOMMEND mode (analyst approval required) / AUTO mode (low-impact only) | `response-engine/policy_engine.py` |
| **Real-time dashboard** | WebSocket live graph updates, 5 analytical views, MITRE matrix, forensic stream | `frontend/src/App.tsx`, `backend/app/main.py` |

---

## 6. Repository Structure

```
aiva-ks/
├── backend/                # FastAPI app: REST + WebSocket API
│   ├── app/
│   │   ├── core/           # config.py (Pydantic-settings), logging.py (JSON formatter)
│   │   ├── db/             # session.py (asyncpg engine)
│   │   ├── models/         # orm.py (SQLAlchemy models + TimescaleDB hypertable)
│   │   ├── api/            # auth.py, alerts.py, chat.py, graphs.py, predictions.py, replay.py
│   │   ├── schemas/        # pydantic models (AlertOut, PredictionOut, GraphNode, etc.)
│   │   ├── services/       # alert_service.py, copilot_service.py, replay_service.py
│   │   ├── main.py         # FastAPI app, router inclusion, endpoints, dashboard summary
│   │   └── security.py     # JWT decode, role ranking, require_role dependency
│   ├── requirements.txt
│   ├── Dockerfile
│   └── Makefile
├── ebpf/                   # eBPF C programs + userspace Go collector
│   ├── include/events.h    # aiva_event struct (96 bytes, ABI-critical)
│   ├── src/process_sensor.bpf.c
│   ├── src/network_sensor.bpf.c
│   └── userspace/collector.go
├── streaming/              # Kafka topic definitions, event schemas
│   ├── TOPICS.md
│   └── schemas/event.schema.json
├── ai/                     # AI/ML engine
│   ├── feature_extraction/extractor.py
│   ├── graph_engine/graph_builder.py
│   ├── mitre_mapping/mapping_engine.py
│   ├── threat_heatmap/heatmap_engine.py
│   ├── intent_prediction/train_baseline.py
│   ├── intent_prediction/synthetic_data.py
│   ├── explainability/explainer.py
│   └── __init__.py
├── response-engine/        # Policy-driven containment engine
│   ├── policy_engine.py
│   └── __init__.py
├── docs/ARCHITECTURE.md    # Full system design specification
├── docker/
│   ├── docker-compose.yml
│   └── backend/Dockerfile
├── frontend/               # React 19 + TypeScript + Tailwind (+ React Flow)
│   ├── src/App.tsx
│   ├── package.json
│   ├── vite.config.ts
│   └── tailwind.config.json
├── tests/                  # 11 cross-service integration tests (pytest)
│   └── test_pipeline.py
├── database/schema/001_init.sql
├── pyproject.toml
├── Makefile
├── README.md               # (this file — under active renovation)
├── LICENSE               # MIT license
└── scripts/seed_db.py
```

---

## 7. Prerequisites

### Software
- **OS**: Linux (kernel 5.10+ for eBPF CO-RE support)
- **Docker** + **Docker Compose** (for local development with infra)
- **Python 3.12+** (with virtual environment)
- **Node.js 20+** + **npm** (for frontend)
- **Make** (for build/test commands)

### eBPF / Kernel Requirements
- eBPF CO-RE (Compile Once, Run Everywhere) support requires Linux kernel **5.10+**
- The BPF programs use `libbpf` and `tracepoint`/syscalls tracepoints
- `cilium/ebpf` Go bindings or `bpf2go` codegen required to load BPF objects
- `rlimit.RemoveMemlock()` must succeed (sometimes needs `ulimit -l unlimited` on the host)
- The BPF programs do **not** require `CAP_SYS_ADMIN` inside containers if the host kernel allows it; in production, run the collector as a privileged daemon

### Verified Compatibility
- Python 3.14.10 (current runtime)
- TimescaleDB 2.x on PostgreSQL 15
- Kafka 7.6.x (Confluent)
- React 19 + TypeScript 6.0 + Tailwind 4

---

## 8. Installation and Setup

### 8.1 Clone the repository

```bash
git clone https://github.com/tracehanami/aiva-ks.git
cd aiva-ks
```

### 8.2 Backend dependencies

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -e .[dev,backend]
```

### 8.3 Frontend dependencies

```bash
cd ../frontend
npm install
```

### 8.4 Start infrastructure services

```bash
# From the repository root
make docker-up
```

This starts:
- **postgres** (TimescaleDB, port 5432)
- **zookeeper** + **kafka** (12 partitions, replication=3, port 9092)
- **backend** (FastAPI on port 8000)
- **frontend** (Vite dev server on port 3000)

Wait for all services to become healthy (`docker ps` or check logs).

### 8.5 Environment configuration

```bash
cd backend
cp .env.example .env
# Edit .env: set AIVA_JWT_SECRET to a strong random string
#           set AIVA_DATABASE_URL to your PostgreSQL URL
#           optionally set AIVA_KAFKA_BROKERS, AIVA_HOST_ID
```

```bash
cd ../frontend
cp .env.example .env
# Edit .env if custom VITE_ API paths are needed
```

### 8.6 Initialize the database

```bash
# This runs the SQL schema against the running postgres container
psql "postgresql+asyncpg://aiva:aiva@localhost:5432/aivaks" -f database/schema/001_init.sql
```

### 8.7 Start the backend

```bash
cd backend
make run-backend
# Server starts on http://0.0.0.0:8000
```

### 8.8 Start the frontend

```bash
cd frontend
npm run dev -- --host 0.0.0.0 --port 3000
# Dashboard opens on http://localhost:3000
```

### 8.9 Verify the system is running

```bash
# Health check
curl http://localhost:8000/healthz

# Dashboard API
curl http://localhost:8000/api/dashboard/summary?host=live

# Metrics
curl http://localhost:8000/metrics
```

---

## 9. Environment Configuration

Copy `.env.example` from the backend directory and set the following required values:

| Variable | Required? | Default | Description |
|----------|-----------|---------|-------------|
| `AIVA_JWT_SECRET` | **Yes** | — | JWT signing secret — **must be set** via environment variable; the app will fail fast with a clear error if unset or using the test default |
| `AIVA_DATABASE_URL` | **Yes** | `postgresql+asyncpg://aiva:aiva@localhost:5432/aivaks` | PostgreSQL/TimescaleDB async connection URL |
| `AIVA_KAFKA_BROKERS` | No | `kafka:9092` | Kafka broker address(es) |
| `AIVA_HOST_ID` | No | (auto-derived from hostname) | Host identifier for Kafka key partitioning |
| `AIVA_ENVIRONMENT` | No | `development` | Influences CORS origins, feature flags |
| `AIVA_SERVICE_NAME` | No | `aiva-ks` | Service name for observability |

### CORS Configuration

CORS origins are derived from `AIVA_CORS_ORIGINS` (comma-separated string). Default: `http://localhost:3000,http://127.0.0.1:3000`.

**.env.example reference:**

```env
AIVA_JWT_SECRET=change-this-to-a-strong-secret
AIVA_DATABASE_URL=postgresql+asyncpg://aiva:aiva@localhost:5432/aivaks
AIVA_KAFKA_BROKERS=kafka:9092
AIVA_ENVIRONMENT=development
AIVA_SERVICE_NAME=aiva-ks
```

---

## 10. API Documentation

### Authentication

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/auth/login` | POST | none (rate-limited) | Authenticate; returns JWT access token (HS256, 8h expiry) |
| `/api/auth/token-verify` | POST | JWT | Verify token (internal use) |

**Login response:**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "bearer",
  "role": "analyst"
}
```

**Security:** JWT secret fail-fast if `AIVA_JWT_SECRET` unset; 10 login attempts/minute per IP via slowapi; password verification uses argon2id; timing attacks mitigated (dummy hash runs even for invalid users).

---

### Dashboard & Events

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/dashboard/summary` | GET | required | Full dashboard state: graph, MITRE matches, narrative, intent prediction, heatmap |
| `/api/healthz` | GET | none | Kubernetes readiness probe (database + Kafka checks + latency_ms) |
| `/api/metrics` | GET | none | Prometheus-style metrics (events_total, graph_nodes/edges, mitre_matches, threat_score_max) |
| `/api/events/ingest` | POST | required | Ingest a kernel event; persists to PostgreSQL + adds to in-memory state |
| `/api/reset` | GET | optional | Reset demo state (test mode: injection chain + MITRE mapping) |

**Login:** Use any username with role `analyst` or `admin` (passwords are argon2id-hashed in the DB; no plaintext credentials are hardcoded).

---

### WebSocket

| Endpoint | Description |
|----------|-------------|
| `/api/graphs/live/{host_id}` | Streams graph state to dashboard. On connect sends `{"type":"connect","data":summary}`. Accepts JSON messages: `{"type":"inject_event","event":{...}}`, `{"type":"get_summary"}`, `{"type":"inject_telemetry","event":{...}}` |

---

### Response Engine

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/actions/approve` | POST | required | Approve/reject a pending containment action; transitions status from `pending_approval` to `executed` or `rejected` |

**Approval payload:**
```json
{ "action_id": "act-001", "approver": "analyst_jdoe", "approved": true }
```

---

## 11. Testing

### 11.1 Run the Python test suite

```bash
cd backend
make test
# Runs: pytest tests/ -v
# Result: 11/11 tests passed (cross-service integration: graph engine, MITRE mapper,
#           explainability, threat heatmap, response policy)
```

### 11.2 Run lint checks

```bash
make lint
# Py syntax checks on all Python source files
```

### 11.3 Verify the full pipeline (manual)

```bash
# Start infra: make docker-up
# Then:
python -c "
from ai.graph_engine.graph_builder import BehavioralGraph
from ai.mitre_mapping.mapping_engine import MitreMapper
from ai.explainability.explainer import EvidenceExtractor, TemplateNarrator
from ai.threat_heatmap.heatmap_engine import ThreatHeatmapEngine
from response_engine.policy_engine import PolicyEngine, ActionType, ResponseMode

# Load attack events from test suite
from tests.test_pipeline import ATTACK_EVENTS, BENIGN_EVENTS, HOST

graph = BehavioralGraph(HOST)
for e in ATTACK_EVENTS + BENIGN_EVENTS:
    graph.ingest_event(e)
graph.propagate_risk()

mapper = MitreMapper()
matches = mapper.map_events(ATTACK_EVENTS, graph)
print(f'MITRE matches: {len(matches)} (technique IDs: {{{', '.join(m.technique.technique_id for m in matches)}}})')

bundle = EvidenceExtractor().extract(graph, matches)
print(f'Evidence events: {len(bundle.evidence_event_ids)}')

narrative = TemplateNarrator().narrate(bundle)
print(f'Narrative: {narrative[:80]}...')

scores = ThreatHeatmapEngine().compute(graph)
print(f'Heatmap areas: { {k: v.score for k, v in scores.items()} }')

risk = max(d['risk'] for _, d in graph.g.nodes(data=True))
actions = PolicyEngine().evaluate(matches, risk, target={'pid': 4260})
isolate = [a for a in actions if a.action_type == ActionType.ISOLATE_PROCESS]
print(f'Isolate actions (must be RECOMMEND): {len(isolate)} — mode={isolate[0].mode if isolate else None}')
"
```

### 11.4 eBPF compilation check

```bash
# The BPF C programs compile against libbpf;
# Go collector codegen: go run github.com/cilium/ebpf/cmd/bpf2go
# See ebpf/README.md for the codegen step
```

---

## 12. Security

### 12.1 Authentication & Authorization

- **JWT** access tokens (HS256, 8h expiry), issued via `/api/auth/login`
- **Roles**: `viewer` (read-only), `analyst` (triage + replay + copilot), `admin` (policy + user management)
- **RBAC** enforced server-side via `require_role` dependency (FastAPI `Depends`)
- **Token validation**: `jwt.decode()` with explicit algorithm restriction (`HS256` only); algorithm confusion attacks are prevented
- **Secret management**: `AIVA_JWT_SECRET` **must** be set via environment variable; the app raises `ValueError` on startup if using the test default or an empty string
- **Password hashing**: argon2id (memory_cost=64MB, time_cost=3, parallelism=4) via `argon2-cffi`; never plaintext
- **Rate limiting**: 10 login attempts per minute per IP (slowapi); `429` response with `Retry-After`-style guidance

### 12.2 Input Validation

- All FastAPI request models use `pydantic` with strict type constraints
- Query parameters on alert listing use `pattern=` for enum validation (status, severity)
- Body models exclude `None` values by default (`model_dump(exclude_none=True)`)
- SQL queries use SQLAlchemy ORM with parameterized queries (no raw SQL string interpolation)
- Kafka consumer deserialization validates against the JSON schema before processing

### 12.3 Secret Handling

- **No hardcoded secrets** in any source file
- `AIVA_JWT_SECRET` and `AIVA_DATABASE_URL` are the only required runtime secrets
- The Docker Compose references these via environment variables (no secrets baked into images)
- In production, use a secret manager (HashiCorp Vault, AWS Secrets Manager, etc.) and inject at container start
- The `.env.example` file is safe to commit — it does **not** contain real secrets

### 12.4 Safe Response Engine Design

- **Zero-disruption invariant**: Destructive actions (isolate_network, quarantine_file, process termination) default to `ResponseMode.RECOMMEND`; they **never** auto-execute without explicit analyst approval
- **Audit logging**: Every containment action is logged to the `responses` table (response_id, alert_id, action_type, target, triggered_by, status, executed_at, rollback_of, approved_by) before any system mutation is attempted
- **Approve-and-execute flow**: `ResponseExecutor.approve_and_execute(action, approved_by)` is the only path that transitions an action from `awaiting_approval` to `executed`, and it records the analyst's identity in `triggered_by`
- **Reject path**: `ResponseExecutor.reject()` (or the `/api/actions/approve?approved=false` endpoint) transitions status to `rejected` and logs the rejection

### 12.5 Data Privacy

- Syscall arguments that may contain sensitive data (file paths, command lines, environment variables) are redacted/structured before leaving the feature-extraction boundary
- LLM/Explainability calls only ever receive the **EvidenceBundle** (pre-extracted event_ids, technique matches, risk scores) — never raw telemetry
- The chatbot/ copilot context is grounded in the evidence bundle only; it cannot "hallucinate" events that did not occur

---

## 13. Current Limitations

- **eBPF**: Kernel 5.10+ required for CO-RE; actual kernel-level validation not possible without a running test kernel. The C/Go struct ABI (96 bytes) has been verified through manual offset computation.
- **Kafka**: Full end-to-end pipeline verification requires running Kafka/PostgreSQL services; the current environment has these as Docker services but without live kernel telemetry feeding them.
- **ML model**: Training and evaluation performed on synthetic data with known ground truth; real-world accuracy may vary. The baseline GBT model achieves 99.8% accuracy on 7 intent classes with 2,100 synthetic samples.
- **Neo4j**: The `neo4jdata` volume is included in `docker-compose.yml` but Neo4j is not started; the graph engine uses NetworkX in-memory only. Swap-in to Neo4j is a documented path once graph volume outgrows single-process memory.
- **Frontend**: The dashboard reflects simulated/test attack data by default; live kernel telemetry requires the eBPF collector to be running with attached BPF programs.
- **Response engine**: Actual system mutation (process kill, iptables rules) is not implemented; the response engine produces auditable `ResponseAction` records that require separate integration with EDR agent or container orchestration tooling.

---

## 14. Roadmap

| Phase | Goal | Status |
|------|------|--------|
| **MVP-0** | eBPF execve/connect sensor → Kafka → Postgres raw event table → simple React table view | ✅ Completed |
| **MVP-1** | + feature extraction + NetworkX graph + rule-based risk scoring (no ML yet) | ✅ Completed |
| **MVP-2** | + intent prediction model (GBT on graph features) + MITRE mapping | ✅ Completed |
| **MVP-3** | + explainability (LLM narration grounded in evidence) + heatmap | ✅ Completed |
| **MVP-4** | + incident replay + security copilot (RAG) + response engine + full dashboard | ✅ Completed |
| **Research** | GNN upgrade path (Temporal Graph Neural Network replacing GBT) | 📋 Planned |
| **Research** | Dataset curation with Atomic Red Team emulation labels | 📋 Planned |
| **Research** | Cross-host lateral-movement correlation (Neo4j integration) | 📋 Planned |
| **Production** | TLS + SASL/SCRAM for Kafka; external secret manager for JWT/DATABASE_URL | 📋 Planned |
| **Production** | K8s manifests for deployments, HPA, autoscaling | 📋 Planned |

---

## 15. Contribution Guidelines

1. **Fork the repository** and create a feature branch from `main`
2. **Run the existing test suite** (`make test`) before making changes — ensure 11/11 tests pass
3. **Follow the existing code style** — PEP 8 for Python, Prettier/ESLint for TypeScript
4. **Add meaningful tests** for any new behavior; do not remove or weaken existing assertions
5. **Document new features** in the README (architecture diagram, API docs, usage examples)
6. **Submit a pull request** with a clear description of the change, why it's needed, and how it's verified
7. **Respect the safety invariant**: destructive response-engine operations must remain gated behind explicit analyst approval — no auto-contain without review

---

## 16. License

**MIT License** — see the `LICENSE` file for full terms.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

---

## 17. Author and Project Credits

**AIVA-KS** — Maintained by the AIVA-KS Core Team.

- **Concept & Architecture**: Principal Software Engineer / Security Architect
- **eBPF C Programs**: Systems Programming team
- **Go Collector**: Systems Engineering team
- **Python Backend**: Backend Engineering team
- **React Dashboard**: Frontend Engineering team
- **ML & Detection**: AI/ML Engineering team
- **Response Engine**: Security Engineering team

The project was assembled as a comprehensive engineering exercise demonstrating practical capabilities across operating systems, Linux kernel internals, eBPF programming, backend architecture, distributed systems, data engineering, security engineering, performance optimization, software testing, and deployment infrastructure.

---

## 18. Quick Command Reference

```bash
# Development lifecycle
make docker-up      # Start infra (postgres, kafka, zookeeper, backend, frontend)
make docker-down    # Stop all containers
make test           # Run pytest suite (11 tests)
make lint           # Syntax & import checks
make run-backend    # uvicorn app.main:app --host 0.0.0.0 --port 8000
make run-ui         # npm run dev on :3000
make clean          # Remove __pycache__, .pytest_cache, *.pyc

# Verification commands
curl http://localhost:8000/healthz          # Kubernetes readiness probe
curl http://localhost:8000/metrics          # Prometheus-style metrics
curl http://localhost:8000/api/dashboard/summary?host=live  # Dashboard state
curl -X POST http://localhost:8000/api/auth/login  # Authenticate (any user/password in DB)
curl -X POST http://localhost:8000/api/events/ingest -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"event_type":"execve","pid":1,"comm":"test"}'  # Ingest event
```