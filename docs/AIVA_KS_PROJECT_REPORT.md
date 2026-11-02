# AIVA-KS Project Report

## AI-Powered Intelligent Kernel Security Visualizer

**Project name:** AIVA-KS (also described in the repository as CHRONOS)  
**Project type:** Linux security monitoring, investigation, and response research platform  
**Document purpose:** Detailed project overview, design, implementation status, limitations, and future work  
**Version:** 1.0

> This report describes the repository as it exists alongside its stated design. Capabilities described as planned, interface-level, or dependent on infrastructure are identified as such; a specification is not treated as proof of a production-ready implementation.

---

## Page 1 — Executive Summary

AIVA-KS is a research platform for understanding suspicious Linux system activity. It is designed to collect low-level behavioral events, organize them into a causal view of system activity, identify patterns associated with known attack techniques, estimate likely attacker objectives, explain the evidence in analyst-friendly language, and recommend policy-controlled response actions.

Traditional endpoint and log-monitoring tools often present analysts with separate alerts and records. A process launch, a sensitive file read, a memory permission change, and an outbound network connection may appear unrelated until an analyst joins them by process identity and time. AIVA-KS focuses on this correlation problem. Its central output is an investigation context: a timeline, a graph of related entities, technique mappings, risk indicators, and a narrative tied to observed evidence.

The intended lifecycle is:

```text
Observe → Normalize → Correlate → Analyze → Explain → Review → Respond
```

The repository contains several substantive analysis components: Python feature extraction, a NetworkX behavioral graph, bounded risk propagation, a baseline gradient-boosted intent model, signature-oriented MITRE ATT&CK mapping, evidence-grounded narrative generation, a threat heatmap, threat-intelligence and UEBA modules, a FastAPI backend, a React/TypeScript frontend, an eBPF sensor prototype, a Go collector, event-streaming schemas, database definitions, and a policy-based response engine.

AIVA-KS is best understood as a research and demonstration codebase, not as a drop-in commercial EDR or a production-certified security control. Some architecture documents describe Kafka, TimescaleDB, Neo4j, live kernel collection, broad dashboard functions, replay, and automated response as a target architecture. The presence of a schema, interface, or design document does not establish that the end-to-end production integration is deployed or operational. Real deployment would require host-specific eBPF validation, durable and authenticated transport, access controls, operational monitoring, data-retention policy, and careful testing of privileged actions.

The project's contribution is the way it connects multiple investigation steps in one workflow. It aims to make kernel-level activity more understandable and actionable while preserving an auditable relationship between conclusions and source evidence. Its response design places policy evaluation and human approval between detection and potentially disruptive action.

---

## Page 2 — Background, Problem, and Motivation

### Security monitoring context

Linux hosts run application services, containers, build agents, databases, developer tools, and security software. Their activity is expressed through processes, files, memory, users, and network sockets. Security-relevant behavior can involve several of these entities in sequence. For example, a shell may launch a downloader, create or execute a file, access credentials, and connect to a remote endpoint. Any one event may have a legitimate explanation; the sequence and its relationships provide the context needed for investigation.

Kernel telemetry can provide useful visibility because it observes selected operations close to their source. eBPF allows programs to attach to supported kernel instrumentation points without maintaining a custom kernel module for every host. However, raw event streams are noisy and technical. Capturing events is only the first step: a monitoring system must normalize them, preserve identity and time information, correlate them, and present conclusions with enough evidence for a human to judge.

### Problem statement

The project addresses four related challenges:

1. **Fragmented evidence:** Process, file, memory, and network observations can be inspected separately, making causal relationships hard to see.
2. **High investigation effort:** Analysts often need to reconstruct event order and process lineage manually.
3. **Inconsistent interpretation:** Different analysts may map the same behavior to different threat concepts or miss relevant techniques.
4. **Unsafe or opaque automation:** A response system that acts on a score without showing its basis may interrupt legitimate work or create operational harm.

### Project objectives

The project's design objectives are to:

- Collect selected process, memory, and network signals from Linux hosts.
- Represent events and entities consistently enough to correlate them.
- Build a directed behavioral graph that captures process relationships and interactions with other resources.
- Generate technique and intent assessments that remain inspectable.
- Produce a chronological account supported by event identifiers and graph evidence.
- Summarize risk across relevant system areas.
- Recommend bounded response actions, with approval controls for disruptive actions.
- Provide a dashboard and API that make the investigation outputs usable.

### Intended users

The primary users are security researchers, Linux defenders, incident responders, and students exploring endpoint telemetry and investigation workflows. The platform can also serve as a prototype for studies of graph-based correlation, interpretable alerting, and human-in-the-loop response. It is not intended to replace established endpoint protection, SIEM, identity, or incident-management products without substantial engineering and validation.

---

## Page 3 — Scope and Requirements

### Functional scope

At a high level, AIVA-KS covers the following functions:

| Area | Intended function | Repository evidence |
|---|---|---|
| Observation | Capture selected Linux kernel events | CO-RE eBPF C sources and event definitions under `ebpf/` |
| Collection | Read and forward telemetry | Go collector prototype and host collection utilities |
| Event representation | Define common event fields and message shape | Streaming event schema and topic documentation |
| Feature extraction | Derive process lineage and behavior indicators | `ai/feature_extraction/` |
| Graph correlation | Connect processes and behavioral entities | `ai/graph_engine/` using NetworkX |
| Threat analysis | Map evidence to ATT&CK techniques and estimate intent | `ai/mitre_mapping/`, `ai/intent_prediction/` |
| Explanation | Produce narratives and event timelines | `ai/explainability/` |
| Risk display | Aggregate subsystem risk values | `ai/threat_heatmap/` |
| Response governance | Evaluate policies and record recommendations/actions | `response-engine/` |
| User access/API | Expose service functions over HTTP | `backend/app/` |
| Analyst interface | Display investigation-oriented UI | `frontend/` |

The repository also includes threat-intelligence and UEBA packages, database schema material, replay and case service interfaces, and project documentation describing broader platform modules. Their production readiness and completeness should be assessed from implementation and integration evidence rather than their inclusion in the design.

### Non-functional requirements

- **Traceability:** An analyst should be able to relate a narrative or recommendation to underlying events and entities.
- **Safety:** Detection should not automatically imply a disruptive response. Policy and approval state must be explicit.
- **Portability:** CO-RE is intended to reduce kernel-version coupling, but actual compatibility depends on kernel features, BTF availability, privileges, and probe attachment support.
- **Resilience:** Event loss, malformed records, unavailable downstream services, and backpressure need to be handled explicitly in a deployed system.
- **Privacy:** Command lines, paths, process metadata, and event payloads may reveal sensitive information; collection and storage need minimization and access controls.
- **Maintainability:** Analysis stages should be separable so that collectors, models, storage, and UI can evolve independently.

### Out of scope for the current report

This document does not claim benchmarked detection accuracy, complete attack coverage, production-scale throughput, or successful deployment across arbitrary Linux distributions. Such claims require repeatable experiments and operational evidence. It also does not recommend enabling privileged monitoring or automated containment on a production host without a separate deployment assessment.

---

## Page 4 — System Architecture and Data Flow

AIVA-KS is organized as a pipeline whose parts can be developed and exercised independently. The target architecture is shown below; deployments may use only a subset of these components.

```text
Linux kernel
    │ selected tracepoints / probes
    ▼
eBPF sensors → userspace collector → normalized event stream
                                      │
                                      ▼
                          feature extraction and correlation
                                      │
                 ┌────────────────────┴────────────────────┐
                 ▼                                         ▼
          behavioral graph                         event persistence
                 │                                         │
                 └──────────────┬──────────────────────────┘
                                ▼
                   MITRE mapping + intent estimate
                                ▼
                    evidence bundle + narrative
                                ▼
                API and analyst dashboard / case review
                                ▼
             policy evaluation → approval → response executor
```

### Observation and collection

The `ebpf/` tree contains CO-RE-oriented C sensor sources and a shared event header. Documented event classes include process creation and execution, networking, file operations, memory mapping or permission changes, and process tracing. A userspace collector is provided under `ebpf/userspace/`. The precise event coverage, attachment compatibility, payload completeness, and loss behavior depend on the host environment and require validation on each target kernel.

### Transport and storage

The design describes Kafka topics for raw and enriched event classes and PostgreSQL/TimescaleDB for structured records and time-series data. The repository includes topic/schema documentation and database schema material. A full deployment still needs configuration, secure credentials, TLS and authorization, retention and partition policies, migration procedures, and operational monitoring. NetworkX is the graph implementation used for local analysis; a Neo4j adapter is discussed as a scaling path rather than a prerequisite for local demonstrations.

### Analysis and presentation

Python components transform event records into graph features, technique matches, intent estimates, risk summaries, and narrative evidence. FastAPI provides service routes, while the React/TypeScript application provides an analyst-facing view. The response engine evaluates candidate actions against policy and approval information. The intended design keeps collection, analysis, and response responsibilities distinct so that privileged access can be minimized and conclusions can be audited.

### Data flow contract

For an end-to-end deployment, every event should carry a stable event ID, timestamp, host identity, event type, process identity, and relevant entity references. Derived objects should retain source event IDs. Missing or uncertain attributes should remain explicitly unknown rather than being inferred silently. This contract supports ordering, deduplication, graph construction, narrative citations, and later replay.

---

## Page 5 — Telemetry, Features, and Behavioral Graph

### Event normalization

Kernel event formats are low-level and can differ by probe and operating environment. A normalization stage should convert them into a common record containing at minimum:

- Event identifier and timestamp, including clock/source information where available.
- Host or sensor identity.
- Event category and operation.
- Process ID, parent process ID, executable identity, and user identity where available.
- Resource attributes such as path, socket endpoint, or memory permissions where captured.
- Provenance indicating the sensor and original event source.

Normalization allows later components to reason about behaviors instead of individual probe-specific layouts. The feature extractor in `ai/feature_extraction/` contains the project's behavioral feature logic. Features include process lineage and indicators such as suspicious memory permissions, sensitive-file activity, and outbound targets. Feature definitions need explicit time windows and missing-data behavior before they can be compared across hosts or experiments.

### Behavioral graph

The graph engine in `ai/graph_engine/` uses a directed NetworkX multigraph. A multigraph can retain multiple relationships between the same entities, which is useful when a process interacts with a file or socket repeatedly. The conceptual node types include processes and resources such as files, sockets, and memory regions. Edges represent actions such as creating a child process, reading or writing a file, connecting to an endpoint, or interacting with another process.

Graph construction adds context beyond an isolated event. A suspicious memory permission change can be examined alongside the process lineage and a tracing operation; a network connection can be associated with the process that opened it. The engine also includes bounded risk propagation and a highest-risk path operation. These methods help prioritize connected evidence, but their outputs are heuristics and should not be interpreted as calibrated probabilities unless experimentally calibrated.

### Risk interpretation

A risk score is a prioritization aid. It does not prove malicious intent. Benign software can exhibit behaviors that resemble attack techniques: debuggers use process tracing, runtimes may request executable memory, and administration tools create network connections or modify sensitive files. Useful deployments therefore need baselines, contextual rules, confidence labels, and analyst feedback. Graph relationships should show why a score increased, and the system should distinguish observed facts from inferred relationships.

### Timeline construction

The explainability component can order event evidence into a chronological timeline. Ordering must account for timestamp precision, buffering, clock changes, and events arriving late. Where order is ambiguous, a timeline should expose that uncertainty instead of implying a precise causal sequence. A timeline complements the graph: the timeline answers “when and in what order?”, while the graph answers “which entities and actions are related?”.

---

## Page 6 — Detection, Intent, and Explainability

### MITRE ATT&CK mapping

The mapper in `ai/mitre_mapping/` associates behavioral signatures with ATT&CK techniques. The project documentation and code focus on examples including command execution, ingress tool transfer, process injection, credential access, and suspicious application-layer or outbound network behavior. A match should be treated as a hypothesis supported by a set of observations, not as proof that a particular adversary or campaign is present.

To make technique mappings useful, each result should include the technique identifier, human-readable name, confidence or rule strength, matching evidence IDs, and known limitations. Signature rules are inspectable and can be updated, but they may miss novel behavior and may produce false positives. ATT&CK is a behavior taxonomy, not a severity scale; severity should be assessed separately.

### Intent prediction

The intent prediction package provides a baseline gradient-boosted model and feature/model tooling. The intended output is a ranked set of likely objectives, such as credential access or data exfiltration. A model score is meaningful only relative to its training data, label definitions, and evaluation procedure. The repository's baseline and synthetic-data utilities are research scaffolding; they do not by themselves establish real-world predictive accuracy. A production study should use representative, properly labeled data, avoid train/test leakage by host or campaign, compare against simple baselines, and report calibration and class-specific errors.

### Evidence-grounded explanation

The explainability module separates extraction of an evidence bundle from narrative rendering. This is a valuable design choice: the evidence bundle can contain the relevant graph path, risk, technique matches, and source event identifiers, while the narrator turns those structured facts into readable prose. Template-based narration is deterministic and does not depend on an external language model. An optional LLM narration path is described in code and documentation; it should receive only minimized, redacted evidence and should not be treated as an independent source of facts.

The phrase “hallucination-free” should be understood as an architectural goal for constrained, evidence-led narration, not as a guarantee supplied by natural-language generation. Narratives need validation so that every factual clause maps to source evidence and uncertainty is preserved. If the model cannot support a claim, the system should omit it or mark it as an inference.

### Heatmap and context modules

The threat heatmap aggregates risk into areas such as process, memory, network, and filesystem activity. The repository also includes UEBA and threat-intelligence packages. Their value depends on data quality, baselines, freshness of intelligence, and explainable matching. Scores should disclose their inputs and avoid suggesting that an aggregate color is a definitive diagnosis.

---

## Page 7 — Backend, Interface, and Response Governance

### API and services

The backend is a Python FastAPI application under `backend/app/`. Its source tree includes API modules for authentication, alerts, chat, graphs, predictions, and replay, as well as service modules for alerts, cases, copilot, and replay. Pydantic schemas define request and response structures; database session and ORM modules support persistence. The documented API includes health and dashboard functions, event ingestion, case operations, scanning and threat-intelligence lookups, response approvals, copilot interaction, and replay operations. Actual availability depends on runtime configuration and service dependencies.

### Frontend

The frontend uses React and TypeScript, with the main application in `frontend/src/`. The product vision includes a dashboard for summary metrics, attack graph, event timeline, MITRE matches, risk heatmaps, and response review. The interface should prioritize rapid orientation while making the evidence behind summaries accessible. It should distinguish live, simulated, and seeded data clearly and show timestamps and host scope so an analyst does not mistake demo state for live telemetry.

### Response policy

The `response-engine/` package separates policy evaluation from execution. Candidate actions can include process isolation, network isolation, file quarantine, or forensic capture. The policy model is designed to prefer recommendation and human approval for disruptive actions, while allowing narrowly defined non-destructive actions under policy. The executor must validate targets, permissions, approval state, and audit context before acting.

The response audit record should identify the triggering evidence, requested action, policy decision, approver or automation identity, execution result, timestamp, and any rollback procedure. In production, response mechanisms need least privilege and strong safeguards against stale PIDs, reused identifiers, symlink races, malformed targets, or partial failures. A score or model output alone must not authorize a destructive operation.

### Security of the platform

The collector may require elevated privileges; downstream analysis and UI processes should not inherit those privileges. Event payloads can contain sensitive paths, command arguments, user identifiers, and network details. Transport and storage require encryption and access controls. Authentication, authorization, secret handling, input validation, audit logging, dependency management, and secure deployment configuration are necessary parts of the system, not optional add-ons.

---

## Page 8 — Implementation Status and Technology Choices

### Current repository components

The project combines C/eBPF, Go, Python, SQL, and TypeScript. Python is used for analysis, graph operations, the API, and tooling; C is used for eBPF programs; Go is used for a collector prototype; SQL describes relational/time-series storage; and React/TypeScript implements the browser interface. This division reflects the different execution environments involved.

| Component | Current role in the repository | Status interpretation |
|---|---|---|
| `ebpf/` | Sensor sources, event definitions, collector documentation | Prototype; host/kernel validation required |
| `streaming/` | Topic documentation and event schema | Contract/design material; broker deployment/configuration required |
| `ai/feature_extraction/` | Behavioral feature derivation | Implemented analysis logic; input quality affects results |
| `ai/graph_engine/` | NetworkX graph and risk utilities | Implemented local graph analysis |
| `ai/intent_prediction/` | Baseline model, training utilities, artifact | Baseline research component; no claim of production accuracy |
| `ai/mitre_mapping/` | Behavior-to-technique signatures | Implemented rule-based mapping; coverage is limited |
| `ai/explainability/` | Evidence extraction, timeline, narrative | Implemented template path; LLM path needs controlled integration |
| `ai/threat_heatmap/`, `ai/ueba/`, `ai/threat_intel/` | Risk aggregation and enrichment modules | Present; data feeds and operational integration determine completeness |
| `backend/` | FastAPI routes, schemas, services, ORM | Application scaffold and service implementation; deployment config needed |
| `frontend/` | React/TypeScript dashboard | UI implementation/scaffolding; feature parity should be checked against vision |
| `response-engine/` | Policy and action logic | Policy component; privileged execution requires careful environment testing |
| `database/` | SQL schema | Schema artifact; migrations, retention, and deployment operations required |

### Technology rationale

- **eBPF CO-RE:** Kernel event observation with portability intent and verifier checks; still dependent on supported kernel capabilities.
- **NetworkX:** Low-friction graph experimentation and local demonstrations; large-scale graph storage may require a dedicated backend.
- **scikit-learn:** A practical baseline for tabular graph-derived features; model quality depends on data and evaluation.
- **FastAPI:** Typed HTTP interfaces, asynchronous support, and generated API documentation.
- **React/TypeScript:** Component-based interface development with compile-time type checking.
- **Kafka and PostgreSQL/TimescaleDB:** Target choices for durable event streaming and time-series storage; operational deployment is a separate concern.

The root `README.md` and architecture documents include quickstart and CI claims. Those should be checked against current configuration before being treated as reproducible guarantees. This report intentionally does not repeat unverified test totals or imply that all listed services are running.

---

## Page 9 — Evaluation, Risks, and Limitations

### Evaluation plan

A credible evaluation should measure each stage and the end-to-end workflow:

1. **Sensor coverage and overhead:** Measure event coverage, event loss under load, CPU and memory use, and host compatibility across a declared kernel matrix.
2. **Normalization correctness:** Compare collected records with controlled ground truth; test ordering, duplicate handling, missing fields, and malformed input.
3. **Graph quality:** Use labeled scenarios to measure entity resolution and relationship precision/recall. Inspect graph fragmentation and false linkage.
4. **Detection quality:** Report precision, recall, false positives per host/time period, and performance by technique and benign workload.
5. **Intent model quality:** Evaluate on held-out hosts or campaigns, report per-class metrics and calibration, and compare to simple rules and majority-class baselines.
6. **Explanation fidelity:** Have reviewers verify that each narrative claim is supported by cited evidence and that uncertainty is stated accurately.
7. **Response safety:** Test approval enforcement, invalid targets, replayed approvals, partial failures, audit records, and rollback procedures in an isolated environment.
8. **Analyst usability:** Measure time to understand a scenario, task completion, and analyst trust calibration; a persuasive narrative is not useful if it overstates evidence.

### Main risks and mitigations

- **False positives:** Legitimate debugging, administration, and runtime behavior may resemble suspicious activity. Use context, allowlists with governance, baselines, and analyst feedback.
- **Missed events or incomplete visibility:** Probe support, kernel configuration, permissions, and buffers affect coverage. Surface sensor health and dropped-event counters.
- **Sensitive telemetry exposure:** Minimize collected fields, redact secrets, encrypt transport/storage, restrict access, and define retention.
- **Model overconfidence:** Use calibration, clear confidence semantics, and visible evidence; never equate a score with certainty.
- **Unsafe containment:** Enforce approval gates, least privilege, target validation, audit records, and recovery steps.
- **Infrastructure complexity:** Kafka, database, UI, and sensor services require deployment, monitoring, backup, and upgrade practices.
- **Specification drift:** Maintain a traceable implementation matrix and label roadmap versus implemented behavior in user-facing materials.

### Limitations

The project's analysis depends on what telemetry is collected and how accurately events are normalized and correlated. Rule-based ATT&CK mappings cover a limited set of behaviors and cannot represent all adversary techniques. A baseline model trained on synthetic or narrow data cannot establish field performance. Natural-language output can mislead if it is not validated against its evidence bundle. Risk propagation can amplify noisy input. Finally, the presence of modules does not prove a resilient end-to-end system: live ingestion, persistence, authentication, scale, fault tolerance, and response execution each need independent verification.

---

## Page 10 — Deployment Approach, Roadmap, and Conclusion

### Recommended staged deployment

1. **Local analysis demonstration:** Use curated or synthetic events to exercise normalization, feature extraction, graph creation, mapping, narration, and dashboard views without kernel privileges.
2. **Single-host sensor prototype:** On a disposable Linux host, validate eBPF attachment and event correctness. Begin with observation-only mode and monitor loss and resource use.
3. **Durable data path:** Add authenticated transport, schema evolution, database migrations, retention controls, backups, and service health monitoring.
4. **Analyst workflow:** Validate authentication, case persistence, event provenance, dashboard states, and access boundaries with representative users.
5. **Response simulation:** Exercise policy decisions and approval flows using a mock executor. Verify that rejected or unapproved actions cannot reach the operating system.
6. **Controlled response pilot:** Only after isolated testing and operational review, enable a narrowly scoped action on a non-critical test fleet with rollback and audit procedures.

### Roadmap

- **Near term:** Consolidate event schemas, document supported kernel versions, add sensor-health and drop metrics, and align README status with actual code.
- **Analysis quality:** Build representative benign and adversarial datasets, define labels, evaluate detection and intent baselines, calibrate scores, and document error cases.
- **Explainability:** Enforce evidence-ID provenance for every generated claim, redact sensitive fields, and test narrative faithfulness.
- **Platform hardening:** Complete authentication and authorization review, secure secrets/configuration, add migrations and retention, and establish service observability.
- **Integration:** Demonstrate a reproducible event path from collector through analysis and API to dashboard, with explicit behavior when Kafka or storage is unavailable.
- **Response safety:** Expand dry-run testing, policy auditability, failure handling, and rollback guidance before enabling privileged actions.
- **Research publication:** Report methodology, datasets, ablations, limitations, and repeatable results rather than architectural aspirations alone.

### Conclusion

AIVA-KS brings together kernel telemetry, behavioral graphs, threat mapping, intent estimation, evidence-led explanation, visual investigation, and guarded response in one research-oriented project. Its strongest design principle is the linkage between low-level observations and analyst-facing conclusions. The graph and evidence bundle provide a foundation for contextual analysis, while response policy offers a place to enforce human oversight.

The repository contains meaningful implementation across these areas, alongside documentation that describes a broader target platform. The next step toward a dependable system is disciplined validation: establish which paths work end to end, measure their accuracy and overhead, document environmental assumptions, and keep proposed capabilities distinct from verified ones. With that work, AIVA-KS can support research into more understandable and safer security operations for Linux systems.

---

## Appendix A — Repository Map

- `ai/` — Feature extraction, graph analysis, intent prediction, ATT&CK mapping, explainability, heatmaps, UEBA, threat intelligence, and scanning.
- `backend/` — FastAPI application, API routes, schemas, database access, and services.
- `database/` — SQL schema artifacts.
- `ebpf/` — eBPF source, event definitions, collector, and sensor documentation.
- `frontend/` — React/TypeScript application and styling.
- `response-engine/` — Policy evaluation and response execution logic.
- `streaming/` — Event schema and streaming topic documentation.
- `tests/` — Automated test suite.
- `docs/` — Architecture, module, deployment, compliance, API, and research documents.

## Appendix B — Glossary

- **ATT&CK:** MITRE's knowledge base of adversary tactics and techniques.
- **CO-RE:** Compile Once, Run Everywhere, an eBPF portability approach using kernel type information.
- **eBPF:** An in-kernel virtual machine and execution framework used for programmable observability and networking tasks.
- **IOC:** Indicator of compromise, such as a suspicious IP address, domain, or file hash.
- **UEBA:** User and Entity Behavior Analytics.
- **XAI:** Explainable Artificial Intelligence; here, methods to expose evidence and reasoning behind model-supported conclusions.
- **Risk diffusion:** Propagation or aggregation of risk across connected graph entities; a prioritization heuristic unless calibrated.
- **Human-in-the-loop:** A workflow in which an authorized person reviews or approves a consequential action.

---

## Appendix C — Telemetry Input Schemas & Sample Attack Dataset

### C.1 Event Contract Schema
Kernel telemetry ingested into the pipeline conforms to the following canonical JSON schema:

```json
{
  "host_id": "string (hostname or UUID)",
  "pid": "integer (process ID)",
  "ppid": "integer (parent process ID)",
  "comm": "string (executable / command name)",
  "time": "string (ISO 8601 UTC timestamp)",
  "syscall": "string (execve | fork | clone | open | write | connect | ptrace | mprotect)",
  "args": {
    "filename": "string (optional)",
    "target_pid": "integer (optional)",
    "addr": "integer (optional)",
    "prot_flags": "integer (optional)",
    "daddr": "string (optional)",
    "dport": "integer (optional)",
    "bytes": "integer (optional)"
  },
  "features": {
    "rwx_mprotect_flag": "boolean (optional)"
  },
  "event_id": "integer (unique sequential identifier)"
}
```

### C.2 Multi-Stage Attack Telemetry Input (`ATTACK_EVENTS`)
The following synthetic telemetry sequence represents an adversary progressing through delivery, process creation, RWX memory staging, ptrace process injection, credential access, and exfiltration:

```json
[
  {
    "host_id": "test-host",
    "pid": 4210,
    "ppid": 1500,
    "comm": "invoice.exe",
    "time": "2026-07-02T10:00:00Z",
    "syscall": "execve",
    "args": { "filename": "/tmp/invoice.exe" },
    "event_id": 1
  },
  {
    "host_id": "test-host",
    "pid": 4210,
    "ppid": 1500,
    "comm": "invoice.exe",
    "time": "2026-07-02T10:00:02Z",
    "syscall": "fork",
    "args": { "target_pid": 4260 },
    "event_id": 2
  },
  {
    "host_id": "test-host",
    "pid": 4260,
    "ppid": 4210,
    "comm": "powershell",
    "time": "2026-07-02T10:00:03Z",
    "syscall": "mprotect",
    "args": { "addr": 140234, "length": 4096, "prot_flags": 7 },
    "features": { "rwx_mprotect_flag": true },
    "event_id": 3
  },
  {
    "host_id": "test-host",
    "pid": 4260,
    "ppid": 4210,
    "comm": "powershell",
    "time": "2026-07-02T10:00:05Z",
    "syscall": "ptrace",
    "args": { "ptrace_request": 6, "target_pid": 890 },
    "event_id": 4
  },
  {
    "host_id": "test-host",
    "pid": 890,
    "ppid": 1,
    "comm": "target_proc",
    "time": "2026-07-02T10:00:07Z",
    "syscall": "open",
    "args": { "filename": "/etc/shadow" },
    "event_id": 5
  },
  {
    "host_id": "test-host",
    "pid": 890,
    "ppid": 1,
    "comm": "target_proc",
    "time": "2026-07-02T10:00:08Z",
    "syscall": "write",
    "args": { "filename": "/tmp/.cache_dump", "bytes": 20480 },
    "event_id": 6
  },
  {
    "host_id": "test-host",
    "pid": 4260,
    "ppid": 4210,
    "comm": "powershell",
    "time": "2026-07-02T10:00:10Z",
    "syscall": "connect",
    "args": { "daddr": "203.0.113.55", "dport": 443 },
    "event_id": 7
  },
  {
    "host_id": "test-host",
    "pid": 5000,
    "ppid": 1,
    "comm": "cron",
    "time": "2026-07-02T10:00:11Z",
    "syscall": "execve",
    "args": { "filename": "/usr/sbin/cron" },
    "event_id": 8
  }
]
```

---

## Appendix D — Core Intelligence Pipeline Implementation (Practical Code)

### D.1 Behavioral Graph Construction & Risk Diffusion (`ai/graph_engine/graph_builder.py`)

```python
import networkx as nx

EDGE_WEIGHTS = {
    "creates": 0.05,
    "writes": 0.10,
    "reads": 0.05,
    "injects": 0.80,    # ptrace/process-injection high risk
    "connects": 0.15,
    "loads": 0.10,
}

class BehavioralGraph:
    def __init__(self, host_id: str, asset_type: str = "WORKSTATION"):
        self.host_id = host_id
        self.g = nx.MultiDiGraph()
        self.asset_multiplier = 1.0

    def add_node(self, node_type: str, key: str, **attrs) -> str:
        nid = f"{node_type}:{key}"
        if nid not in self.g:
            self.g.add_node(nid, type=node_type, risk=0.0, **attrs)
        return nid

    def add_edge(self, src: str, dst: str, relation: str, event_id: int, **attrs):
        weight = EDGE_WEIGHTS.get(relation, 0.05)
        self.g.add_edge(src, dst, key=relation, relation=relation, weight=weight, event_id=event_id, **attrs)

    def ingest_event(self, event: dict):
        etype = event["syscall"]
        proc_node = self.add_node("Process", f"{event['host_id']}:{event['pid']}", label=event.get("comm", "?"))
        
        if etype in ("fork", "clone"):
            child_node = self.add_node("Process", f"{event['host_id']}:{event['args']['target_pid']}", label="child")
            self.add_edge(proc_node, child_node, "creates", event.get("event_id", 0))
        elif etype == "ptrace":
            target_node = self.add_node("Process", f"{event['host_id']}:{event['args']['target_pid']}", label="ptrace_target")
            self.add_edge(proc_node, target_node, "injects", event.get("event_id", 0))
        elif etype == "connect":
            args = event.get("args", {})
            sock_node = self.add_node("Socket", f"{event['host_id']}:{args['daddr']}:{args['dport']}", label=f"{args['daddr']}:{args['dport']}")
            self.add_edge(proc_node, sock_node, "connects", event.get("event_id", 0))
        elif etype in ("open", "write"):
            path = event.get("args", {}).get("filename", "unknown")
            file_node = self.add_node("File", f"{event['host_id']}:{path}", label=path)
            self.add_edge(proc_node, file_node, "writes" if etype == "write" else "reads", event.get("event_id", 0))

    def propagate_risk(self, decay: float = 0.7, iterations: int = 3):
        for n in self.g.nodes:
            out_edges = self.g.out_edges(n, data=True)
            self.g.nodes[n]["risk"] = max((d["weight"] for _, _, d in out_edges), default=0.0)

        for _ in range(iterations):
            updates = {}
            for n in self.g.nodes:
                inherited = max((self.g.nodes[p]["risk"] * decay for p in self.g.predecessors(n)), default=0.0)
                updates[n] = min(1.0, max(self.g.nodes[n]["risk"], inherited) * self.asset_multiplier)
            for n, r in updates.items():
                self.g.nodes[n]["risk"] = r
```

### D.2 Evidence-Grounded XAI Narrative Generator (`ai/explainability/explainer.py`)

```python
from dataclasses import dataclass, field
from ai.mitre_mapping.mapping_engine import TechniqueMatch

@dataclass
class EvidenceBundle:
    host_id: str
    root_process: str
    highest_risk_path: list[str]
    technique_matches: list[TechniqueMatch]
    overall_risk_score: float
    evidence_event_ids: list[int] = field(default_factory=list)

class TemplateNarrator:
    def narrate(self, bundle: EvidenceBundle) -> str:
        if not bundle.technique_matches:
            return f"No significant attack techniques were identified on {bundle.host_id}."
        
        chain_str = " -> ".join(bundle.highest_risk_path) or bundle.root_process
        lines = [
            f"On host {bundle.host_id}, the process chain {chain_str} reached an overall risk score of {bundle.overall_risk_score:.2f}.",
            "The following MITRE ATT&CK techniques were identified, ordered by kill-chain phase:"
        ]
        for m in bundle.technique_matches:
            lines.append(f"  - {m.technique.name} ({m.technique.technique_id}, confidence {m.confidence*100:.0f}%) — {m.rationale}")
        lines.append(f"Evidence spans {len(bundle.evidence_event_ids)} correlated events.")
        return "\n".join(lines)
```

### D.3 Policy-Driven Response Engine (`response-engine/policy_engine.py`)

```python
from enum import Enum
from dataclasses import dataclass
import uuid

class ActionType(str, Enum):
    ISOLATE_PROCESS = "isolate_process"
    ISOLATE_NETWORK = "isolate_network"
    QUARANTINE_FILE = "quarantine_file"
    MEMORY_SNAPSHOT = "memory_snapshot"
    ALERT_ONLY = "alert_only"

class ResponseMode(str, Enum):
    RECOMMEND = "recommend"
    AUTO = "auto"

@dataclass
class Policy:
    name: str
    technique_ids: set[str]
    min_confidence: float
    min_risk: float
    action: ActionType
    mode: ResponseMode

class PolicyEngine:
    def __init__(self, policies: list[Policy] | None = None):
        self.policies = policies or [
            Policy("credential-theft-snapshot", {"T1003"}, 0.6, 0.3, ActionType.MEMORY_SNAPSHOT, ResponseMode.AUTO),
            Policy("injection-isolate-recommend", {"T1055"}, 0.7, 0.5, ActionType.ISOLATE_PROCESS, ResponseMode.RECOMMEND),
            Policy("exfil-network-isolate-recommend", {"T1041"}, 0.6, 0.5, ActionType.ISOLATE_NETWORK, ResponseMode.RECOMMEND),
            Policy("catch-all-alert", set(), 0.0, 0.2, ActionType.ALERT_ONLY, ResponseMode.AUTO),
        ]

    def evaluate(self, matches, overall_risk: float, target: dict):
        match_by_id = {m.technique.technique_id: m for m in matches}
        actions = []
        for p in self.policies:
            if p.technique_ids:
                triggered = any(tid in match_by_id and match_by_id[tid].confidence >= p.min_confidence for tid in p.technique_ids)
            else:
                triggered = True
            if triggered and overall_risk >= p.min_risk:
                status = "awaiting_approval" if p.mode == ResponseMode.RECOMMEND else "pending"
                actions.append({
                    "id": str(uuid.uuid4())[:8],
                    "action": p.action.value,
                    "mode": p.mode.value,
                    "status": status,
                    "policy": p.name
                })
        return actions
```

---

## Appendix E — Verified Pipeline Execution Output Artifacts

Execution of `python3 demo_full_pipeline.py` against the synthetic telemetry sequence generates the following runtime verification output:

```
================================================================================
           AIVA-KS — INTELLIGENT KERNEL SECURITY PIPELINE DEMO
================================================================================

[1/5] Ingesting Syscall Telemetry & Propagating Risk...
      ✔ Ingested 8 events across host 'test-host'
      ✔ Graph topology: 8 nodes, 6 edges

[2/5] Mapping Behavioral Evidence to MITRE ATT&CK Techniques...
      ✔ Detected 4 technique matches across kill-chain phases:
        • [T1055] Process Injection                (Phase: Defense Evasion, Confidence: 90%)
        • [T1003] OS Credential Dumping            (Phase: Credential Access, Confidence: 75%)
        • [T1071] Application Layer Protocol       (Phase: Command and Control, Confidence: 35%)
        • [T1041] Exfiltration Over C2 Channel     (Phase: Exfiltration, Confidence: 50%)

--------------------------------------------------------------------------------
                       EXPLAINABILITY NARRATIVE (XAI)
--------------------------------------------------------------------------------
On host test-host, the process chain invoice.exe -> child reached an overall risk score of 0.80. The following MITRE ATT&CK techniques were identified, ordered by kill-chain phase:
  - Process Injection (T1055, confidence 90%) — ptrace call targeting another process; preceded by an RWX memory region (shellcode staging pattern)
  - OS Credential Dumping (T1003, confidence 75%) — access to credential store file(s): ['/etc/shadow']
  - Application Layer Protocol (T1071, confidence 35%) — outbound connection on a common C2/blend-in port
  - Exfiltration Over C2 Channel (T1041, confidence 50%) — large file write followed by outbound connection
Evidence spans 5 correlated events.

--------------------------------------------------------------------------------
                          CHRONOLOGICAL TIMELINE
--------------------------------------------------------------------------------
Attack timeline:
  2026-07-02T10:00:00Z  invoice.exe (pid 4210) executed /tmp/invoice.exe
  2026-07-02T10:00:02Z  invoice.exe (pid 4210) spawned child pid 4260
  2026-07-02T10:00:03Z  powershell (pid 4260) flipped a memory region to RWX (possible shellcode staging)
  2026-07-02T10:00:05Z  powershell (pid 4260) used ptrace on pid 890 (possible injection)
  2026-07-02T10:00:07Z  target_proc (pid 890) accessed credential store /etc/shadow
  2026-07-02T10:00:08Z  target_proc (pid 890) wrote 20480 bytes to /tmp/.cache_dump
  2026-07-02T10:00:10Z  powershell (pid 4260) connected to 203.0.113.55:443

--------------------------------------------------------------------------------
                           THREAT HEATMAP MATRIX
--------------------------------------------------------------------------------
{
  "process": {
    "score": 0.666,
    "peak_node": "Process:test-host:4260",
    "peak_risk": 0.8,
    "node_count": 4
  },
  "network": {
    "score": 0.56,
    "peak_node": "Socket:test-host:203.0.113.55:443",
    "peak_risk": 0.56,
    "node_count": 1
  },
  "filesystem": {
    "score": 0.392,
    "peak_node": "File:test-host:/etc/shadow",
    "peak_risk": 0.392,
    "node_count": 2
  },
  "memory": {
    "score": 0.56,
    "peak_node": "MemoryRegion:test-host:4260:140234",
    "peak_risk": 0.56,
    "node_count": 1
  }
}

--------------------------------------------------------------------------------
                     RESPONSE ENGINE RECOMMENDATIONS
--------------------------------------------------------------------------------
  [auto]       Action: memory_snapshot    Status: unsupported          Policy: credential-theft-snapshot
  [recommend]  Action: isolate_process    Status: awaiting_approval    Policy: injection-isolate-recommend
  [auto]       Action: alert_only         Status: pending              Policy: catch-all-alert

================================================================================
           ✔ PIPELINE EXECUTION COMPLETED SUCCESSFULLY
================================================================================
```

---

## Appendix F — Early-Boot Security Audit & Posture Output

Running `python -m chronos.intelligence.boot_scanner` audits early-boot security posture and outputs a structured audit ledger:

### F.1 Terminal Output
```text
================================================================================
        CHRONOS LINUX & UBUNTU BOOT SECURITY & INTEGRITY AUDITOR        
================================================================================
  Target Host:       cachyos-x8664
  Audit Timestamp:   2026-10-28T14:47:51.150444+00:00
  Scan Duration:     0.062s
  Overall Posture:   CLEAN & SECURE
  Summary:           2 findings (Critical: 0, High: 0, Medium: 0, Low: 2)
--------------------------------------------------------------------------------
  1. [LOW]      Kernel Posture — Kernel Lockdown Inactive
     Path:        /sys/kernel/security/lockdown
     Description: Kernel lockdown mode is disabled ([none]), allowing unsigned kmods and direct memory access.
     Remedy:      Enable kernel lockdown via kernel parameter 'lockdown=integrity' or Secure Boot.

  2. [LOW]      Kernel Posture — Kernel is Tainted (Value: 12800)
     Path:        /proc/sys/kernel/tainted
     Description: Kernel taint flag indicates proprietary or out-of-tree kernel modules loaded.
     Remedy:      Review loaded modules using 'lsmod' and verify cryptographic signatures.

================================================================================
[*] Audit ledger written to: /tmp/chronos-boot-audit.json
```

### F.2 Audit Ledger JSON Artifact (`/tmp/chronos-boot-audit.json`)
```json
{
  "timestamp": "2026-10-28T14:47:51.150444+00:00",
  "host": "cachyos-x8664",
  "duration_seconds": 0.062,
  "overall_status": "CLEAN & SECURE",
  "total_findings": 2,
  "critical_count": 0,
  "high_count": 0,
  "medium_count": 0,
  "low_count": 2,
  "findings": [
    {
      "category": "Kernel Posture",
      "title": "Kernel Lockdown Inactive",
      "severity": "LOW",
      "target_path": "/sys/kernel/security/lockdown",
      "description": "Kernel lockdown mode is disabled ([none]), allowing unsigned kmods and direct memory access.",
      "remediation": "Enable kernel lockdown via kernel parameter 'lockdown=integrity' or Secure Boot."
    },
    {
      "category": "Kernel Posture",
      "title": "Kernel is Tainted (Value: 12800)",
      "severity": "LOW",
      "target_path": "/proc/sys/kernel/tainted",
      "description": "Kernel taint flag indicates proprietary or out-of-tree kernel modules loaded.",
      "remediation": "Review loaded modules using 'lsmod' and verify cryptographic signatures."
    }
  ],
  "system_metadata": {
    "kernel_cmdline": "BOOT_IMAGE=/boot/vmlinuz-linux-cachyos root=UUID=e663535f-3995-40a8-9e48-b889d62a8865 rw loglevel=3",
    "lockdown_state": "[none] integrity confidentiality",
    "kernel_taint": 12800
  }
}
```

---

## Appendix G — REST API & Telemetry Ingestion Input/Output

### G.1 Authentication Request & Response (`POST /api/auth/login`)

**Input HTTP Request:**
```http
POST /api/auth/login HTTP/1.1
Host: 127.0.0.1:8000
Content-Type: application/json

{
  "username": "analyst",
  "password": "password123"
}
```

**Output HTTP Response (200 OK):**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsImtpZCI6ImN1cnJlbnQiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJhbmFseXN0Iiwicm9sZSI6ImFkbWluIiwiaXNzIjoiYWl2YS1rcyIsImlhdCI6MTc5MzE5ODMzMCwiZXhwIjoxNzkzMTk5MjMwLCJqdGkiOiJ4d1VNeEpFb3JkN0VGN3h5VkxDY2tBIn0...",
  "token_type": "bearer",
  "role": "admin"
}
```

### G.2 Telemetry Health & Live Engine Probe (`GET /api/health`)

**Input HTTP Request:**
```http
GET /api/health HTTP/1.1
Host: 127.0.0.1:8000
Authorization: Bearer <TOKEN>
```

**Output HTTP Response (200 OK):**
```json
{
  "status": "ok",
  "current_mode": "live",
  "host": "cachyos-x8664",
  "live_host": "cachyos-x8664",
  "test_host": "test-host",
  "nodes": 103,
  "collector_mode": "psutil",
  "pipeline_metrics": {
    "events_per_sec": 0.367,
    "consumer_lag": 0,
    "consumer_connected": false,
    "dropped_events": 0,
    "invalid_events": 0,
    "dead_lettered_events": 0,
    "dead_letter_failures": 0,
    "queue_full_drops": 0,
    "collector_dropped_events": 0,
    "kernel_ringbuf_lost": null,
    "collector_metrics_age_seconds": null
  }
}
```
