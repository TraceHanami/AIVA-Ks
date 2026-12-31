import asyncio
from datetime import datetime, timezone
import json
import logging
import os
import socket
import sys
import uuid
from uuid import uuid4
from typing import Any, Optional

from pydantic import BaseModel

from app.core.config import settings
from app.core.logging import info, error, debug, warning, get_logger

from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.middleware import SlowAPIMiddleware

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Depends
from fastapi.middleware.cors import CORSMiddleware

# Add paths for AI engine and response engine
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../response-engine")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "ai_bridge")))

from ai.explainability.explainer import AttackNarrativeGenerator, EvidenceExtractor, TemplateNarrator
from ai.graph_engine.graph_builder import BehavioralGraph
from ai.mitre_mapping.mapping_engine import MitreMapper
from ai.threat_heatmap.heatmap_engine import ThreatHeatmapEngine
from ai.intent_prediction.train_baseline import IntentPredictor
from policy_engine import PolicyEngine
from tests.test_pipeline import ATTACK_EVENTS, BENIGN_EVENTS, HOST
from app.db.session import get_session
from app.models.orm import Event, Host

app_logger.info(
    "AIVA-KS API starting",
    service_name=settings.service_name,
    environment=settings.environment,
    cors_origins=settings.cors_origins,
)

app = FastAPI(
    title="AIVA-KS API",
    description="AI-Powered Intelligent Kernel Security Visualizer & Response Engine",
    version="1.0.0",
)

# Rate limiting configuration
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)

# Include API routers
from app.api.alerts import router as alerts_router
from app.api.auth import router as auth_router
from app.api.chat import router as chat_router
from app.api.graphs import router as graphs_router
from app.api.predictions import router as predictions_router
from app.api.replay import router as replay_router

app.include_router(auth_router, prefix="/api/auth", tags=["auth"])
app.include_router(alerts_router, prefix="/api/alerts", tags=["alerts"])
app.include_router(graphs_router, prefix="/api/graphs", tags=["graphs"])
app.include_router(predictions_router, prefix="/api/predictions", tags=["predictions"])
app.include_router(chat_router, prefix="/api/copilot", tags=["copilot"])
app.include_router(replay_router, prefix="/api/replay", tags=["replay"])


class EventIngest(BaseModel):
    event_type: str
    pid: int
    ppid: Optional[int] = 1
    comm: str
    target_pid: Optional[int] = None
    target_ip: Optional[str] = None
    target_port: Optional[int] = None
    target_path: Optional[str] = None
    prot_flags: Optional[str] = None
    anomaly_score: Optional[float] = 0.0
    timestamp: Optional[str] = None


class ActionApproveRequest(BaseModel):
    action_id: str
    approver: str = "security_lead"
    approved: bool = True


# In-Memory Security Engine State
class SecurityState:
    def __init__(self, host_id: str = HOST):
        self.host_id = host_id
        self.graph = BehavioralGraph(host_id)
        self.events: list[dict[str, Any]] = []
        self.mitre_matches: list[Any] = []
        self.threat_scores: dict[str, float] = {}
        self.pending_actions: list[dict[str, Any]] = []
        self.audit_log: list[dict[str, Any]] = []
        self.investigation_notes: list[dict[str, Any]] = []
        self.chat_history: list[dict[str, Any]] = [
            {
                "id": str(uuid.uuid4()),
                "role": "assistant",
                "content": "AIVA-KS Copilot initialized. I can explain kernel syscall anomalies, MITRE ATT&CK kill-chain mapping, graph blast radiuses, and policy containment actions.",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        ]
        self.reset_to_demo()

    def reset_to_demo(self):
        self.graph = BehavioralGraph(self.host_id)
        self.events = [dict(e) for e in (ATTACK_EVENTS + BENIGN_EVENTS)]
        for event in self.events:
            self.graph.ingest_event(event)
        self.graph.propagate_risk()
        self.recompute()

    def recompute(self):
        mapper = MitreMapper()
        self.mitre_matches = mapper.map_events(self.events, self.graph)
        self.threat_scores = ThreatHeatmapEngine().compute(self.graph)

        overall_risk = max((d.get("risk", 0.0) for _, d in self.graph.g.nodes(data=True)), default=0.0)
        target = {"pid": 4260, "host_id": self.host_id}
        evaluated_actions = PolicyEngine().evaluate(self.mitre_matches, overall_risk, target=target)

        self.pending_actions = [
            {
                "action_id": f"act-{i+1:03d}",
                "policy_name": act.policy_name,
                "action_type": act.action_type.value,
                "target": act.target,
                "mode": act.mode.value,
                "requires_approval": (act.mode.value == "recommend"),
                "status": "pending_approval" if act.status == "awaiting_approval" else act.status,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            for i, act in enumerate(evaluated_actions)
        ]


class SecurityEngineManager:
    def __init__(self):
        self.live_host_id = socket.gethostname()
        self.test_host_id = "test-host"
        
        # Test attack state (initialized with simulated kill-chain)
        self.test_state = SecurityState(host_id=self.test_host_id)
        self.test_state.reset_to_demo()
        
        # Live OS state (initialized cleanly, populated by live telemetry)
        self.live_state = SecurityState(host_id=self.live_host_id)
        self.live_state.events = []
        self.live_state.graph = BehavioralGraph(self.live_host_id)

    def get_state(self, host_mode: str = "live") -> SecurityState:
        if host_mode == "test":
            return self.test_state
        return self.live_state


manager = SecurityEngineManager()


@app.get("/api/health")
async def health(host: Optional[str] = "live"):
    st = manager.get_state(host)
    return {
        "status": "ok",
        "current_mode": host,
        "host": st.host_id,
        "live_host": manager.live_host_id,
        "test_host": manager.test_host_id,
        "nodes": len(st.graph.g.nodes),
    }


@app.get("/healthz")
async def readiness_check():
    """Kubernetes-style readiness probe."""
    import time

    checks = {
        "database": False,
        "kafka": False,
    }

    start_time = time.time()

    try:
        from app.db.session import get_session
        async for session in get_session():
            from sqlalchemy import select
            result = await session.execute(select(1))
            result.fetchone()
            checks["database"] = True
            break
    except Exception:
        checks["database"] = False

    try:
        from aiokafka import AIOKafkaConsumer
        consumer = AIOKafkaConsumer(
            "raw.events",
            bootstrap_servers=settings.kafka_bootstrap_servers,
            group_id=settings.kafka_group_id,
            auto_offset_reset="earliest",
        )
        await consumer.start()
        await consumer.stop()
        checks["kafka"] = True
    except Exception:
        checks["kafka"] = False

    latency_ms = (time.time() - start_time) * 1000.0

    all_healthy = all(checks.values())

    return {
        "status": "healthy" if all_healthy else "degraded",
        "checks": checks,
        "latency_ms": round(latency_ms, 2),
        "version": "1.0.0",
    }


@app.get("/metrics")
async def metrics():
    """Prometheus-style metrics endpoint."""
    from datetime import datetime, timezone

    st = manager.get_state("live")

    # Count events by category
    category_counts: dict[str, int] = {}
    for event in st.events:
        cat = event.get("category", "unknown")
        category_counts[cat] = category_counts.get(cat, 0) + 1

    return {
        "service": settings.service_name,
        "environment": settings.environment,
        "uptime_seconds": None,  # would be tracked by process start time
        "events_total": len(st.events),
        "events_by_category": category_counts,
        "graph_nodes": len(st.graph.g.nodes) if st.graph and st.graph.g else 0,
        "graph_edges": len(st.graph.g.edges) if st.graph and st.graph.g.edges else 0,
        "mitre_matches": len(st.mitre_matches),
        "threat_score_max": max(
            (d.get("risk", 0.0) for _, d in st.graph.g.nodes(data=True)), default=0.0
        )
        if st.graph and st.graph.g and st.graph.g.nodes
        else 0.0,
    }


@app.post("/api/reset")
async def reset_demo(host: Optional[str] = "test"):
    st = manager.get_state(host)
    st.reset_to_demo()
    return {"status": "reset_complete", "events_count": len(st.events)}


@app.get("/api/dashboard/summary")
async def get_dashboard_summary(host: Optional[str] = "live"):
    st = manager.get_state(host)

    # Compute MITRE matches if not already done
    if not st.mitre_matches and st.events:
        mapper = MitreMapper()
        st.mitre_matches = mapper.map_events(ATTACK_EVENTS, st.graph)

    bundle = EvidenceExtractor().extract(st.graph, st.mitre_matches)
    narrative = TemplateNarrator().narrate(bundle) if st.events else "Listening for active kernel syscalls and process activity on host..."
    timeline = AttackNarrativeGenerator().generate_timeline(st.events)
    timeline_summary = AttackNarrativeGenerator().generate_summary(timeline)
    heatmap_json = ThreatHeatmapEngine().to_dashboard_json(st.threat_scores)

    # Build feature vector for intent prediction from extractor features + graph
    from ai.feature_extraction.extractor import FeatureExtractor
    extractor = FeatureExtractor()
    extracted_features: dict[str, any] = {}

    for event in st.events:
        enriched = extractor.process_event(event)
        for k, v in enriched.get("features", {}).items():
            extracted_features[k] = v

    # Derive graph-based features from the behavioral graph
    if st.graph and st.graph.g and st.graph.g.nodes:
        max_risk = max(
            (d.get("risk", 0.0) for _, d in st.graph.g.nodes(data=True)),
            default=0.0
        )
        node_risks = [d.get("risk", 0.0) for _, d in st.graph.g.nodes(data=True)]
        mean_risk = sum(node_risks) / len(node_risks) if node_risks else 0.0
        injects_count = sum(
            1 for _, _, d in st.graph.g.edges(data=True)
            if d.get("relation") == "injects"
        )
        rwx_count = sum(
            1 for _, d in st.graph.g.nodes(data=True)
            if d.get("type") == "MemoryRegion" and d.get("suspicious", False)
        )
        child_count = sum(
            1 for _, _, d in st.graph.g.edges(data=True)
            if d.get("relation") in ("creates",)
        )
    else:
        max_risk = 0.0
        mean_risk = 0.0
        injects_count = 0
        rwx_count = 0
        child_count = 0

    # Derive MITRE-based features
    credential_access_count = 0
    if st.mitre_matches:
        for match in st.mitre_matches:
            if match.technique.technique_id == "T1003":
                credential_access_count = len(match.evidence_event_ids)

    # Construct the 11-dimensional feature vector matching FEATURE_NAMES order
    feature_dict = {
        "max_node_risk": max_risk,
        "mean_node_risk": mean_risk,
        "injects_edge_count": injects_count,
        "rwx_mprotect_count": rwx_count,
        "credential_file_access_count": credential_access_count,
        "file_write_bytes_rate": extracted_features.get("file_modification_rate_bps", 0.0),
        "distinct_outbound_targets": int(extracted_features.get("network_burst_score", 0)),
        "process_lifespan_s": extracted_features.get("process_lifespan_s", 0.0),
        "syscall_rate_overall": extracted_features.get("syscall_frequency", {}).get("overall", 0.0),
        "child_process_count": child_count,
        "rwx_mprotect_flag": 1.0 if extracted_features.get("rwx_mprotect_flag", False) else 0.0,
    }

    # Run intent prediction using the loaded model
    predictor = IntentPredictor()
    prediction_info = {}
    try:
        prediction_result = predictor.predict(feature_dict)
        if prediction_result:
            intent_class, confidence = prediction_result
            prediction_info = {
                "intent_class": intent_class,
                "confidence": round(confidence * 100, 1),
            }
    except Exception:
        prediction_info = {}

    mitre_list = [
        {
            "technique_id": m.technique.technique_id,
            "name": m.technique.name,
            "tactic": m.technique.tactic,
            "confidence": round(m.confidence * 100, 1),
            "description": m.rationale or f"Kill-chain phase: {m.technique.tactic}",
            "evidence": [f"Event ID {eid}" for eid in getattr(m, "evidence_event_ids", [])] or [m.rationale],
        }
        for m in st.mitre_matches
    ]

    nodes = []
    for node_id, data in st.graph.g.nodes(data=True):
        nodes.append({
            "id": str(node_id),
            "type": data.get("type", "unknown"),
            "label": data.get("label", str(node_id)),
            "risk": round(float(data.get("risk", 0.0)), 3),
            "metadata": {k: v for k, v in data.items() if k not in ["type", "label", "risk"]},
        })

    edges = []
    for u, v, k, data in st.graph.g.edges(keys=True, data=True):
        edges.append({
            "id": f"{u}->{v}:{k}",
            "source": str(u),
            "target": str(v),
            "relation": data.get("relation", "linked"),
            "weight": round(float(data.get("weight", 1.0)), 2),
        })

    return {
        "host_id": st.host_id,
        "host_mode": host,
        "live_host_id": manager.live_host_id,
        "test_host_id": manager.test_host_id,
        "overall_risk": round(max((n["risk"] for n in nodes), default=0.0), 3),
        "threat_heatmap": heatmap_json,
        "mitre_matches": mitre_list,
        "narrative": narrative,
        "timeline_summary": timeline_summary,
        "timeline_events": [
            {
                "timestamp": e.get("time") or e.get("timestamp", "N/A"),
                "event_type": e.get("syscall") or e.get("event_type", "unknown"),
                "pid": e.get("pid"),
                "comm": e.get("comm"),
                "anomaly_score": e.get("anomaly_score", 0.0),
                "details": {k: v for k, v in e.items() if k not in ["timestamp", "time", "event_type", "syscall", "pid", "comm", "anomaly_score"]},
            }
            for e in sorted(st.events, key=lambda x: str(x.get("time") or x.get("timestamp", "")))
        ],
        "graph": {
            "nodes": nodes,
            "edges": edges,
        },
        "response_actions": st.pending_actions,
        "audit_log": st.audit_log,
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "total_events": len(st.events),
            "mitre_count": len(mitre_list),
            "pending_approvals": len([a for a in st.pending_actions if a["status"] == "pending_approval"]),
        },
        "prediction": prediction_info,
    }
async def ingest_event(
    event: EventIngest,
    host: Optional[str] = "live",
    session: AsyncSession = Depends(get_session),
):
    event_dict = event.model_dump(exclude_none=True)
    if "timestamp" not in event_dict or not event_dict["timestamp"]:
        event_dict["timestamp"] = datetime.now(timezone.utc).isoformat()

    # Ensure host exists in hosts table
    host_id = event_dict.get("host_id") or host
    host_uuid = uuid.UUID(host_id) if isinstance(host_id, str) else host_id
    result = await session.execute(select(Host).where(Host.host_id == host_uuid))
    if not result.scalar_one_or_none():
        await session.execute(
            insert(Host).values(
                host_id=host_uuid,
                hostname=host,
                first_seen=datetime.now(timezone.utc),
                last_seen=datetime.now(timezone.utc),
            )
        )

    # Convert time string to datetime if needed
    from datetime import datetime as dt
    time_val = event_dict.get("timestamp")
    if isinstance(time_val, str):
        try:
            time_val = dt.fromisoformat(time_val.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            time_val = dt.now(dt.timezone.utc)

    # Persist the event
    await session.execute(
        insert(Event).values(
            event_id=uuid4().int >> 64,
            time=time_val,
            host_id=host_uuid,
            pid=event_dict.get("pid", 0),
            tid=event_dict.get("tid"),
            ppid=event_dict.get("ppid", 1),
            uid=event_dict.get("uid", 0),
            comm=event_dict.get("comm", "?"),
            syscall=event_dict.get("event_type", "execve"),
            category=event_dict.get("event_type", "process")[:10].lower(),
            args=event_dict.get("args", {}),
            return_code=event_dict.get("anomaly_score", 0),
        )
    )
    await session.commit()

    # Add to in-memory state for real-time dashboard
    st = manager.get_state(host)
    st.add_event(event_dict)

    return {"status": "ingested", "host_mode": host, "event": event_dict, "persisted": True}


class ActionApproveRequest(BaseModel):
    action_id: str
    approver: str = "security_lead"
    approved: bool = True


@app.post("/api/actions/approve")
async def approve_action(req: ActionApproveRequest, host: Optional[str] = "live"):
    st = manager.get_state(host)
    for action in st.pending_actions:
        if action["action_id"] == req.action_id:
            if req.approved:
                action["status"] = "executed"
                st.audit_log.insert(0, {
                    "id": str(uuid.uuid4()),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "actor": req.approver,
                    "action_id": req.action_id,
                    "action_type": action["action_type"],
                    "target": action["target"],
                    "status": "SUCCESS",
                    "details": f"Human-in-the-loop approved and executed {action['action_type']} on {action['target']}",
                })
            else:
                action["status"] = "rejected"
                st.audit_log.insert(0, {
                    "id": str(uuid.uuid4()),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "actor": req.approver,
                    "action_id": req.action_id,
                    "action_type": action["action_type"],
                    "target": action["target"],
                    "status": "REJECTED",
                    "details": f"Analyst rejected containment action {action['action_type']}",
                })
            return {"status": "updated", "action": action}
    raise HTTPException(status_code=404, detail="Action ID not found")


class CopilotQuestion(BaseModel):
    message: str


@app.post("/api/copilot/chat")
async def copilot_chat(req: CopilotQuestion, host: Optional[str] = "live"):
    st = manager.get_state(host)
    user_msg = {
        "id": str(uuid.uuid4()),
        "role": "user",
        "content": req.message,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    st.chat_history.append(user_msg)

    q = req.message.lower()
    bundle = EvidenceExtractor().extract(st.graph, st.mitre_matches)

    if "what happened" in q or "summary" in q or "explain" in q or "attack" in q:
        techniques_summary = ", ".join(f"{t.technique.technique_id} ({t.technique.name})" for t in bundle.technique_matches) or "No critical attack techniques confirmed yet."
        chain = " -> ".join(bundle.highest_risk_path) or "Nominal execution tree"
        reply = (
            f"**Environment Assessment for Host `{st.host_id}` ({host.upper()} MODE):**\n\n"
            f"• **Identified Attack Chain:** `{chain}`\n"
            f"• **Overall Propagated Risk:** {bundle.overall_risk_score * 100:.1f}%\n"
            f"• **MITRE ATT&CK Techniques:** {techniques_summary}\n"
            f"• **Active Graph Entities:** {len(st.graph.g.nodes)} nodes, {len(st.graph.g.edges)} causal relationships\n"
            f"• **Pending Mitigations:** {len([a for a in st.pending_actions if a['status'] == 'pending_approval'])} containment action(s) awaiting approval."
        )

    elif "isolate" in q or "contain" in q or "kill" in q or "response" in q or "policy" in q:
        reply = (
            f"**Policy & Response Status for Host `{st.host_id}`:**\n\n"
            f"• There are currently **{len(st.pending_actions)}** policy actions evaluated by the Response Engine.\n"
            f"• Safety Invariant: In accordance with zero-disruption policy safeguards, destructive actions require explicit human-in-the-loop analyst authorization before enforcement."
        )
    elif "mitre" in q or "technique" in q:
        techniques_str = "\n".join([f"- **[{m.technique.technique_id}] {m.technique.name}**: {m.technique.description} (Confidence: {m.confidence*100:.0f}%)" for m in st.mitre_matches]) if st.mitre_matches else "No anomalous MITRE techniques triggered on this host."
        reply = f"**Identified MITRE ATT&CK Mapping for `{st.host_id}`:**\n\n{techniques_str}"
    else:
        reply = (
            f"Based on real-time graph behavioral analysis for host `{st.host_id}` ({host} mode):\n\n"
            f"- Graph topology: {len(st.graph.g.nodes)} nodes, {len(st.graph.g.edges)} edges\n"
            f"- Peak risk propagation score: {max((d.get('risk', 0.0) for _, d in st.graph.g.nodes(data=True)), default=0.0):.2f}\n"
            f"- Telemetry events recorded: {len(st.events)}. How would you like to investigate further?"
        )

    bot_msg = {
        "id": str(uuid.uuid4()),
        "role": "assistant",
        "content": reply,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    st.chat_history.append(bot_msg)

    return {"reply": bot_msg, "history": st.chat_history}


@app.get("/api/copilot/history")
async def copilot_history(host: Optional[str] = "live"):
    st = manager.get_state(host)
    return {"history": st.chat_history}


@app.websocket("/api/graphs/live/{host_id}")
async def live_graph_updates(websocket: WebSocket, host_id: str):
    """
    Streams graph state to the dashboard for the selected host.
    On connect, sends the current dashboard summary.
    Accepts JSON messages for event injection: {"type": "inject_event", "event": {...}}
    """
    await websocket.accept()
    try:
        # Send current dashboard summary on connect
        summary = await _get_dashboard_summary(manager, host_id)
        await websocket.send_text(json.dumps({"type": "connect", "data": summary}))

        while True:
            data = await websocket.receive_text()
            message = json.loads(data)
            msg_type = message.get("type")

            if msg_type == "inject_event":
                event = message.get("event", {})
                await _inject_event_through_session(event, host_id, manager)

                # Broadcast updated graph state
                summary = await _get_dashboard_summary(manager, host_id)
                await websocket.send_text(json.dumps({"type": "update", "data": summary}))

            elif msg_type == "get_summary":
                summary = await _get_dashboard_summary(manager, host_id)
                await websocket.send_text(json.dumps({"type": "summary", "data": summary}))

            elif msg_type == "inject_telemetry":
                event = message.get("event", {})
                st = manager.get_state(host_id)
                st.add_event(event)
                summary = await _get_dashboard_summary(manager, host_id)
                await websocket.send_text(json.dumps({"type": "update", "data": summary}))

    except WebSocketDisconnect:
        pass


async def _get_dashboard_summary(manager, host_id: str) -> dict:
    """Get dashboard summary for a host via the main app endpoint logic."""
    from fastapi.testclient import TestClient
    from app.main import app as fastapi_app
    
    # Use the main FastAPI app to get the summary
    client = TestClient(fastapi_app)
    resp = client.get(f"/api/dashboard/summary?host={host_id}")
    if resp.status_code == 200:
        return resp.json()
    # Fallback: compute manually
    st = manager.get_state(host_id)
    return await _compute_dashboard_summary_fallback(st, manager)


async def _compute_dashboard_summary_fallback(st, manager) -> dict:
    """Fallback dashboard summary computation."""
    from ai.explainability.explainer import EvidenceExtractor, TemplateNarrator
    from ai.graph_engine.graph_builder import AttackNarrativeGenerator
    from ai.mitre_mapping.mapping_engine import MitreMapper
    from ai.threat_heatmap.heatmap_engine import ThreatHeatmapEngine
    from ai.intent_prediction.train_baseline import IntentPredictor
    
    if not st.mitre_matches and st.events:
        mapper = MitreMapper()
        st.mitre_matches = mapper.map_events(ATTACK_EVENTS, st.graph)

    bundle = EvidenceExtractor().extract(st.graph, st.mitre_matches)
    narrative = TemplateNarrator().narrate(bundle) if st.events else "Listening for active kernel syscalls and process activity on host..."
    timeline = AttackNarrativeGenerator().generate_timeline(st.events)
    timeline_summary = AttackNarrativeGenerator().generate_summary(timeline)
    heatmap_json = ThreatHeatmapEngine().to_dashboard_json(st.threat_scores)

    # Build feature vector for intent prediction
    from ai.feature_extraction.extractor import FeatureExtractor
    extractor = FeatureExtractor()
    extracted_features = {}
    for event in st.events:
        enriched = extractor.process_event(event)
        for k, v in enriched.get("features", {}).items():
            extracted_features[k] = v

    from ai_bridge.feature_bridge import FeatureVector
    feature_vector = FeatureVector.from_extractor_and_graph(extracted_features, st.graph, st.mitre_matches)
    predictor = IntentPredictor()
    prediction_info = None
    if feature_vector:
        d = {
            "max_node_risk": float(feature_vector.max_node_risk),
            "mean_node_risk": float(feature_vector.mean_node_risk),
            "injects_edge_count": float(feature_vector.injects_edge_count),
            "rwx_mprotect_count": float(feature_vector.rwx_mprotect_count),
            "credential_file_access_count": float(feature_vector.credential_file_access_count),
            "file_write_bytes_rate": float(feature_vector.file_write_bytes_rate),
            "distinct_outbound_targets": float(feature_vector.distinct_outbound_targets),
            "process_lifespan_s": float(feature_vector.process_lifespan_s),
            "syscall_rate_overall": float(feature_vector.syscall_rate_overall),
            "child_process_count": float(feature_vector.child_process_count),
            "rwx_mprotect_flag": float(feature_vector.rwx_mprotect_flag),
        }
        try:
            prediction_result = predictor.predict(d)
            if prediction_result:
                intent_class, confidence = prediction_result
                prediction_info = {
                    "intent_class": intent_class,
                    "confidence": round(confidence * 100, 1),
                }
        except Exception:
            prediction_info = None

    mitre_list = [
        {
            "technique_id": m.technique.technique_id,
            "name": m.technique.name,
            "tactic": m.technique.tactic,
            "confidence": round(m.confidence * 100, 1),
            "description": m.rationale or f"Kill-chain phase: {m.technique.tactic}",
            "evidence": [f"Event ID {eid}" for eid in getattr(m, "evidence_event_ids", [])] or [m.rationale],
        }
        for m in st.mitre_matches
    ]

    if st.events:
        nodes = []
        for node_id, data in st.graph.g.nodes(data=True):
            nodes.append({
                "id": str(node_id),
                "type": data.get("type", "unknown"),
                "label": data.get("label", str(node_id)),
                "risk": round(float(data.get("risk", 0.0)), 3),
                "metadata": {k: v for k, v in data.items() if k not in ["type", "label", "risk"]},
            })
        edges = []
        for u, v, k, data in st.graph.g.edges(keys=True, data=True):
            edges.append({
                "id": f"{u}->{v}:{k}",
                "source": str(u),
                "target": str(v),
                "relation": data.get("relation", "linked"),
                "weight": round(float(data.get("weight", 1.0)), 2),
            })
    else:
        nodes = []
        edges = []

    return {
        "host_id": st.host_id,
        "host_mode": "live",
        "live_host_id": manager.live_host_id,
        "test_host_id": manager.test_host_id,
        "overall_risk": round(max((n["risk"] for n in nodes), default=0.0), 3) if nodes else 0.0,
        "threat_heatmap": heatmap_json,
        "mitre_matches": mitre_list,
        "narrative": narrative,
        "timeline_summary": timeline_summary,
        "timeline_events": [
            {
                "timestamp": e.get("time") or e.get("timestamp", "N/A"),
                "event_type": e.get("syscall") or e.get("event_type", "unknown"),
                "pid": e.get("pid"),
                "comm": e.get("comm"),
                "anomaly_score": e.get("anomaly_score", 0.0),
                "details": {k: v for k, v in e.items() if k not in ["timestamp", "time", "event_type", "syscall", "pid", "comm", "anomaly_score"]},
            }
            for e in sorted(st.events, key=lambda x: str(x.get("time") or x.get("timestamp", "")))
        ],
        "graph": {
            "nodes": nodes,
            "edges": edges,
        },
        "response_actions": st.pending_actions,
        "audit_log": st.audit_log,
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "total_events": len(st.events),
            "mitre_count": len(mitre_list),
            "pending_approvals": len([a for a in st.pending_actions if a["status"] == "pending_approval"]),
        },
    }


async def _inject_event_through_session(event: dict, host_id: str, manager) -> None:
    """Inject an event through the database session and update in-memory state."""
    from datetime import datetime as dt
    from uuid import uuid4
    from sqlalchemy import insert
    from sqlalchemy.ext.asyncio import AsyncSession
    from sqlalchemy.future import select as async_select
    from app.models.orm import Host, Event

    event_dict = event.model_dump(exclude_none=True) if hasattr(event, 'model_dump') else event

    if "timestamp" not in event_dict or not event_dict["timestamp"]:
        event_dict["timestamp"] = dt.now(dt.timezone.utc).isoformat()

    # Ensure host exists in hosts table
    host_id_val = event_dict.get("host_id") or host_id
    host_uuid = uuid.UUID(host_id_val) if isinstance(host_id_val, str) else host_id_val

    async for session in get_session():
        # Ensure host exists
        result = await session.execute(
            select(Host).where(Host.host_id == host_uuid)
        )
        if not result.scalar_one_or_none():
            await session.execute(
                insert(Host).values(
                    host_id=host_uuid,
                    hostname=host_id,
                    first_seen=dt.now(dt.timezone.utc),
                    last_seen=dt.now(dt.timezone.utc),
                )
            )

        # Convert time string to datetime if needed
        time_val = event_dict.get("timestamp")
        if isinstance(time_val, str):
            try:
                time_val = dt.fromisoformat(time_val.replace("Z", "+00:00"))
            except (ValueError, TypeError):
                time_val = dt.now(dt.timezone.utc)

        # Persist the event
        await session.execute(
            insert(Event).values(
                event_id=uuid4().int >> 64,
                time=time_val,
                host_id=host_uuid,
                pid=event_dict.get("pid", 0),
                tid=event_dict.get("tid"),
                ppid=event_dict.get("ppid", 1),
                uid=event_dict.get("uid", 0),
                comm=event_dict.get("comm", "?"),
                syscall=event_dict.get("event_type", "execve"),
                category=event_dict.get("event_type", "process")[:10].lower(),
                args=event_dict.get("args", {}),
                return_code=event_dict.get("anomaly_score", 0),
            )
        )
        await session.commit()

        # Add to in-memory state for real-time dashboard
        st = manager.get_state(host_id)
        st.add_event(event_dict)
        break
