from contextlib import asynccontextmanager
import asyncio
from datetime import datetime, timezone
import os
import socket
import sys
import uuid
from typing import Any, Optional
import psutil

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

# Add paths for AI engine and response engine
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../response-engine")))

from ai.explainability.explainer import AttackNarrativeGenerator, EvidenceExtractor, TemplateNarrator
from ai.graph_engine.graph_builder import BehavioralGraph
from ai.mitre_mapping.mapping_engine import MitreMapper
from ai.threat_heatmap.heatmap_engine import ThreatHeatmapEngine
from ai.threat_intel.threat_intel_engine import ThreatIntelEngine
from ai.ueba.ueba_engine import UebaEngine
from app.services.case_service import CaseService
from app.services.replay_service import ReplayService
from policy_engine import PolicyEngine, ResponseExecutor
from tests.test_pipeline import ATTACK_EVENTS, BENIGN_EVENTS, HOST
from chronos.api.security import (
    ROLE_ORDER,
    Principal,
    decode_access_token,
    request_limiter,
    token_revoked_locally,
    validate_security_config,
)
from chronos.response.audit import append_audit_record, verify_audit_chain
from chronos.response.process_identity import capture_process_identity
from chronos.config.settings import get_settings
from app.api.auth import router as backend_auth_router
from app.api.graphs import router as backend_graphs_router
from chronos.api.routers import scanner as scanner_router
from chronos.storage.store import PostgresStore

scanner = scanner_router.scanner

threat_intel = ThreatIntelEngine()
ueba = UebaEngine()
case_service = CaseService()
replay_service = ReplayService()



async def live_collector_worker(app_manager):
    """Background async worker that collects live host telemetry and feeds the live security state."""
    print(f"[*] Starting automatic live host telemetry collector for {app_manager.live_host_id}...")
    st = app_manager.live_state

    # 1. Baseline process tree snapshot
    count = 0
    for proc in psutil.process_iter(['pid', 'ppid', 'name', 'cmdline']):
        try:
            pinfo = proc.info
            pid = pinfo['pid']
            ppid = pinfo['ppid'] or 1
            comm = pinfo['name'] or f"proc_{pid}"
            cmdline = " ".join(pinfo['cmdline'] or [])

            st.add_event({
                "event_type": "execve",
                "pid": pid,
                "ppid": ppid,
                "comm": comm,
                "target_path": cmdline[:100] if cmdline else f"/{comm}",
                "anomaly_score": 0.0,
            })
            count += 1
            if count >= 35:
                break
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # 2. Initial network connections
    try:
        connections = psutil.net_connections(kind='inet')
        for conn in connections:
            if conn.raddr and conn.pid:
                try:
                    p = psutil.Process(conn.pid)
                    comm = p.name()
                except Exception:
                    comm = "network_proc"

                st.add_event({
                    "event_type": "connect",
                    "pid": conn.pid,
                    "ppid": 1,
                    "comm": comm,
                    "target_ip": conn.raddr.ip,
                    "target_port": conn.raddr.port,
                    "anomaly_score": 0.05,
                })
    except (psutil.AccessDenied, Exception):
        pass

    print(f"[+] Baseline initialized with {len(st.events)} live host events.")

    # 3. Continuous real-time polling loop (Ultra-fast 0.5s cadence)
    seen_pids = set(psutil.pids())
    tick = 0
    while True:
        try:
            await asyncio.sleep(0.5)
            tick += 1
            current_pids = set(psutil.pids())
            new_pids = current_pids - seen_pids

            for pid in new_pids:
                try:
                    p = psutil.Process(pid)
                    ppid = p.ppid()
                    comm = p.name()
                    cmdline = " ".join(p.cmdline())

                    anomaly = 0.0
                    if any(susp in comm.lower() for susp in ["bash", "sh", "python", "curl", "wget", "nmap", "nc", "socat"]):
                        anomaly = 0.25

                    # Perform real-time on-access static & signature scan on executed binary path
                    try:
                        exe_path = p.exe()
                        if exe_path and os.path.exists(exe_path):
                            scan_res = scanner.scan_file(exe_path)
                            if scan_res.is_threat:
                                anomaly = max(anomaly, scan_res.confidence)
                                print(f"[DEFENDER ALERT] Malicious binary detected on-access: {exe_path} ({scan_res.threat_name})")
                    except (psutil.AccessDenied, Exception):
                        pass

                    st.add_event({
                        "event_type": "execve",
                        "pid": pid,
                        "ppid": ppid,
                        "comm": comm,
                        "target_path": cmdline[:120] if cmdline else f"/{comm}",
                        "anomaly_score": anomaly,
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

            seen_pids = current_pids

            # Sample active network sockets every 3 ticks (1.5s) to avoid system call overhead
            if tick % 3 == 0:
                try:
                    for conn in psutil.net_connections(kind='inet'):
                        if conn.raddr and conn.pid:
                            try:
                                p = psutil.Process(conn.pid)
                                comm = p.name()
                            except Exception:
                                comm = "network_proc"
                            st.add_event({
                                "event_type": "connect",
                                "pid": conn.pid,
                                "ppid": 1,
                                "comm": comm,
                                "target_ip": conn.raddr.ip,
                                "target_port": conn.raddr.port,
                                "anomaly_score": 0.05,
                            })
                except Exception:
                    pass

        except asyncio.CancelledError:
            break
        except Exception:
            await asyncio.sleep(2.0)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = app.state.settings
    validate_security_config(require_users=False, settings=settings)
    store = PostgresStore(settings.DATABASE_URL) if settings.DATABASE_URL else None
    app.state.store = store
    if not settings.COLLECTOR_ENABLED:
        task = None
    else:
        task = asyncio.create_task(live_collector_worker(manager))
    try:
        yield
    finally:
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        if store:
            await store.close()


settings = get_settings()
app = FastAPI(
    title="AIVA-KS API",
    description="AI-Powered Intelligent Kernel Security Visualizer & Response Engine",
    version="1.0.0",
    lifespan=lifespan,
)
app.state.settings = settings

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def authenticate_rest(request: Request, call_next):
    if request.url.path in {"/api/auth/login", "/livez"} or request.method == "OPTIONS":
        return await call_next(request)
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return JSONResponse({"detail": "Bearer authentication required"}, status_code=401)
    try:
        principal = decode_access_token(token)
    except HTTPException as exc:
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    if token_revoked_locally(principal.jti):
        return JSONResponse({"detail": "Token has been revoked"}, status_code=401)
    minimum = "admin" if request.url.path == "/api/reset" else (
        "read_only" if request.url.path == "/api/auth/ws-ticket" else "analyst"
    )
    if request.method not in {"GET", "HEAD", "OPTIONS"} and ROLE_ORDER.get(principal.role, -1) < ROLE_ORDER[minimum]:
        return JSONResponse({"detail": "Insufficient role"}, status_code=403)
    request.state.principal = principal
    return await call_next(request)



app.include_router(backend_auth_router, prefix="/api/auth")
app.include_router(backend_graphs_router, prefix="/api/graphs", tags=["Graphs"])
app.include_router(scanner_router.router, prefix="/api")


@app.get("/livez", include_in_schema=False)
async def liveness():
    return {"status": "ok"}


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
    model_config = ConfigDict(extra="forbid")
    action_id: str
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

        self.pending_actions = []
        for i, act in enumerate(evaluated_actions):
            target = dict(act.target)
            if act.action_type == ActionType.ISOLATE_PROCESS and target.get("pid") is not None:
                target["process_identity"] = capture_process_identity(int(target["pid"]))
            unsupported = act.status == "unsupported"
            action = {
                "action_id": f"act-{i+1:03d}",
                "policy_name": act.policy_name,
                "action_type": act.action_type.value,
                "target": target,
                "mode": act.mode.value,
                "supported": not unsupported,
                "requires_approval": act.mode.value == "recommend" and not unsupported,
                "status": "unsupported" if unsupported else "pending_approval" if act.status == "awaiting_approval" else act.status,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self.pending_actions.append(action)
            if unsupported:
                append_audit_record(self.audit_log, {
                    "id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
                    "actor": "system", "action_id": action["action_id"],
                    "action_type": action["action_type"], "target": target,
                    "status": "UNSUPPORTED", "details": "No executor capability is configured.",
                })


    def add_event(self, event: dict[str, Any]):
        # Normalize event attributes for graph and MITRE mapping engines
        normalized = dict(event)
        if "syscall" not in normalized:
            normalized["syscall"] = normalized.get("event_type", "execve").replace("sys_enter_", "")
        if "time" not in normalized:
            normalized["time"] = normalized.get("timestamp", datetime.now(timezone.utc).isoformat())
        if "host_id" not in normalized:
            normalized["host_id"] = self.host_id
        if "event_id" not in normalized:
            normalized["event_id"] = len(self.events) + 1

        args = normalized.setdefault("args", {})
        if "target_pid" in normalized and normalized["target_pid"]:
            args["target_pid"] = normalized["target_pid"]
        if "target_ip" in normalized and normalized["target_ip"]:
            args["daddr"] = normalized["target_ip"]
        if "target_port" in normalized and normalized["target_port"]:
            args["dport"] = normalized["target_port"]
        if "target_path" in normalized and normalized["target_path"]:
            args["filename"] = normalized["target_path"]
        if "prot_flags" in normalized and normalized["prot_flags"]:
            args["prot_flags"] = normalized["prot_flags"]
            if "rwx" in str(normalized["prot_flags"]).lower() or str(normalized["prot_flags"]) == "7":
                normalized.setdefault("features", {})["rwx_mprotect_flag"] = True

        # Enrich event via Threat Intelligence Fusion Engine
        normalized = threat_intel.enrich_event(normalized)

        self.events.append(normalized)
        self.graph.ingest_event(normalized)
        self.graph.propagate_risk()
        self.recompute()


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


@app.post("/api/reset")
async def reset_demo(host: Optional[str] = "test"):
    st = manager.get_state(host)
    st.reset_to_demo()
    return {"status": "reset_complete", "events_count": len(st.events)}


@app.get("/api/dashboard/summary")
async def get_dashboard_summary(host: Optional[str] = "live"):
    st = manager.get_state(host)
    bundle = EvidenceExtractor().extract(st.graph, st.mitre_matches)
    narrative = TemplateNarrator().narrate(bundle) if st.events else "Listening for active kernel syscalls and process activity on host..."
    timeline = AttackNarrativeGenerator().generate_timeline(st.events)
    timeline_summary = AttackNarrativeGenerator().generate_summary(timeline)
    heatmap_json = ThreatHeatmapEngine().to_dashboard_json(st.threat_scores)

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
        "audit_integrity_valid": verify_audit_chain(st.audit_log),
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "total_events": len(st.events),
            "mitre_count": len(mitre_list),
            "pending_approvals": len([a for a in st.pending_actions if a["status"] == "pending_approval"]),
        },
    }


@app.post("/api/events/ingest")
async def ingest_event(event: EventIngest, host: Optional[str] = "live"):
    event_dict = event.model_dump(exclude_none=True)
    if "timestamp" not in event_dict or not event_dict["timestamp"]:
        event_dict["timestamp"] = datetime.now(timezone.utc).isoformat()
    st = manager.get_state(host)
    st.add_event(event_dict)
    return {"status": "ingested", "host_mode": host, "event": event_dict}


@app.post("/api/actions/approve")
async def approve_action(req: ActionApproveRequest, request: Request, host: Optional[str] = "live"):
    principal: Principal = request.state.principal
    peer = request.client.host if request.client else "unknown"
    request_limiter.check(f"approval:{principal.username}:{peer}", limit=10)
    st = manager.get_state(host)
    for action in st.pending_actions:
        if action["action_id"] == req.action_id:
            if action.get("supported") is False or action.get("status") == "unsupported":
                append_audit_record(st.audit_log, {
                    "id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
                    "actor": principal.username, "action_id": req.action_id,
                    "action_type": action["action_type"], "target": action["target"],
                    "status": "UNSUPPORTED", "details": "Action is not executable by this build.",
                })
                return {"status": "unsupported", "action": action}
            if req.approved:
                append_audit_record(st.audit_log, {
                    "id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
                    "actor": principal.username, "action_id": req.action_id,
                    "action_type": action["action_type"], "target": action["target"],
                    "status": "APPROVED", "details": "Authenticated analyst approved the action.",
                })
                executor = ResponseExecutor()
                # Build ResponseAction to invoke real remediation logic
                from policy_engine import ActionType, ResponseAction, ResponseMode
                try:
                    act_obj = ResponseAction(
                        response_id=action["action_id"],
                        action_type=ActionType(action["action_type"]),
                        target=action.get("target", {}),
                        triggered_by=action.get("policy_name", "manual_approval"),
                        mode=ResponseMode.RECOMMEND,
                        status="awaiting_approval",
                    )
                    executed_act = executor.approve_and_execute(act_obj, approved_by=principal.username)
                    exec_details = executed_act.triggered_by
                    action["status"] = executed_act.status
                    audit_status = "SIMULATED" if executed_act.status == "simulated" else "EXECUTED"
                except Exception as e:
                    exec_details = f"Execution failed: {e}"
                    action["status"] = "failed"
                    audit_status = "FAILED"

                append_audit_record(st.audit_log, {
                    "id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
                    "actor": principal.username,
                    "action_id": req.action_id,
                    "action_type": action["action_type"],
                    "target": action["target"],
                    "status": audit_status, "details": exec_details,
                })
            else:
                action["status"] = "rejected"
                append_audit_record(st.audit_log, {
                    "id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
                    "actor": principal.username,
                    "action_id": req.action_id,
                    "action_type": action["action_type"],
                    "target": action["target"],
                    "status": "REJECTED", "details": f"Analyst rejected {action['action_type']}.",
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

    # Dynamic contextual response grounded in live telemetry & graph for the selected host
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


# ==============================================================================
# v2.0 MODULE ENDPOINTS (Threat Intel, Case Workspace, UEBA, Replay)
# ==============================================================================

# 1. Threat Intelligence Fusion (Module 11)
@app.get("/api/threat_intel/feed")
async def get_threat_intel_feed():
    return {
        "ioc_count": len(threat_intel.feed),
        "indicators": [
            {
                "indicator": i.indicator,
                "indicator_type": i.indicator_type,
                "threat_actor": i.threat_actor,
                "campaign": i.campaign,
                "severity": i.severity,
                "confidence": i.confidence,
                "description": i.description,
                "tags": i.tags,
            }
            for i in threat_intel.feed.values()
        ],
    }


@app.get("/api/threat_intel/lookup")
async def lookup_threat_indicator(query: str):
    hit = threat_intel.lookup(query)
    if not hit:
        return {"hit": False, "query": query}
    return {
        "hit": True,
        "indicator": {
            "indicator": hit.indicator,
            "indicator_type": hit.indicator_type,
            "threat_actor": hit.threat_actor,
            "campaign": hit.campaign,
            "severity": hit.severity,
            "confidence": hit.confidence,
            "description": hit.description,
            "tags": hit.tags,
        },
    }


# 2. Case Management Workspace (Module 12)
class CreateCaseRequest(BaseModel):
    title: str
    host_id: str = "cachyos-x8664"
    severity: str = "HIGH"
    assigned_to: str = "Lead_SOC_Analyst"
    evidence_event_ids: Optional[list[int]] = []
    mitre_technique_ids: Optional[list[str]] = []


class AddNoteRequest(BaseModel):
    author: str = "Lead_SOC_Analyst"
    content: str


@app.get("/api/cases")
async def list_cases():
    return {"cases": case_service.list_cases()}


@app.post("/api/cases")
async def create_case(req: CreateCaseRequest):
    c = case_service.create_case(
        title=req.title,
        host_id=req.host_id,
        severity=req.severity,
        assigned_to=req.assigned_to,
        evidence_event_ids=req.evidence_event_ids,
        mitre_technique_ids=req.mitre_technique_ids,
    )
    return {"status": "created", "case": c.to_dict()}


@app.get("/api/cases/{case_id}")
async def get_case(case_id: str):
    c = case_service.get_case(case_id)
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    return {"case": c.to_dict()}


@app.post("/api/cases/{case_id}/notes")
async def add_case_note(case_id: str, req: AddNoteRequest):
    try:
        note = case_service.add_note(case_id, author=req.author, content=req.content)
        return {"status": "note_added", "note": note.__dict__}
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")


@app.get("/api/cases/{case_id}/export")
async def export_case_binder(case_id: str):
    try:
        binder = case_service.export_case_binder(case_id)
        return binder
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")


# 3. User & Entity Behavior Analytics (Module 17)
@app.get("/api/ueba/anomalies")
async def get_ueba_anomalies(host: Optional[str] = "live"):
    st = manager.get_state(host)
    anomalies = ueba.analyze_events(st.events)
    return {
        "host_id": st.host_id,
        "anomaly_count": len(anomalies),
        "anomalies": [
            {
                "user_id": a.user_id,
                "user_name": a.user_name,
                "anomaly_type": a.anomaly_type,
                "severity": a.severity,
                "anomaly_score": a.anomaly_score,
                "evidence": a.evidence,
                "timestamp": a.timestamp,
            }
            for a in anomalies
        ],
    }


# 4. Digital Twin Attack Simulation & Replay (Module 19)
class BuildReplayRequest(BaseModel):
    host_id: str = "cachyos-x8664"


@app.post("/api/replay/build")
async def build_replay_session(req: BuildReplayRequest, host: Optional[str] = "test"):
    st = manager.get_state(host)
    session_id = replay_service.build_digital_twin_replay(req.host_id, st.events)
    return {"status": "built", "session_id": session_id, "host_id": req.host_id}


@app.get("/api/replay/step")
async def get_replay_step(session_id: str, step: int = 1):
    sn = replay_service.get_snapshot(session_id, step)
    if not sn:
        raise HTTPException(status_code=404, detail="Replay session or step not found")
    return sn



