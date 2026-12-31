import asyncio
import json
from typing import Dict, Set

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy.ext.asyncio import AsyncSession

# Lazy imports to avoid circular dependencies
_managers = None
_evidence_extractor = None
_template_narrator = None
_attack_narrative_generator = None
_threat_heatmap_engine = None
_mitre_mapper = None


def _get_manager():
    global _managers
    if _managers is None:
        from app.main import manager
        _managers = manager
    return _managers


def _get_evidence_extractor():
    global _evidence_extractor
    if _evidence_extractor is None:
        from ai.explainability.explainer import EvidenceExtractor
        _evidence_extractor = EvidenceExtractor()
    return _evidence_extractor


def _get_template_narrator():
    global _template_narrator
    if _template_narrator is None:
        from ai.explainability.explainer import TemplateNarrator
        _template_narrator = TemplateNarrator()
    return _template_narrator


def _get_attack_narrative_generator():
    global _attack_narrative_generator
    if _attack_narrative_generator is None:
        from ai.explainability.explainer import AttackNarrativeGenerator
        _attack_narrative_generator = AttackNarrativeGenerator()
    return _attack_narrative_generator


def _get_threat_heatmap_engine():
    global _threat_heatmap_engine
    if _threat_heatmap_engine is None:
        from ai.threat_heatmap.heatmap_engine import ThreatHeatmapEngine
        _threat_heatmap_engine = ThreatHeatmapEngine()
    return _threat_heatmap_engine


def _get_mitre_mapper():
    global _mitre_mapper
    if _mitre_mapper is None:
        from ai.mitre_mapping.mapping_engine import MitreMapper
        _mitre_mapper = MitreMapper()
    return _mitre_mapper


router = APIRouter()


@router.websocket("/live/{host_id}")
async def live_graph_updates(websocket: WebSocket, host_id: str):
    """
    Streams graph state to the dashboard for the selected host.
    On connect, sends the current dashboard summary.
    Accepts JSON messages for event injection: {"event_type": "...", "pid": N, ...}
    """
    await websocket.accept()
    try:
        # Send current dashboard summary on connect
        manager = _get_manager()
        summary = await _get_dashboard_summary(manager, host_id)
        await websocket.send_text(json.dumps({"type": "connect", "data": summary}))

        while True:
            data = await websocket.receive_text()
            message = json.loads(data)
            msg_type = message.get("type")

            if msg_type == "inject_event":
                # Inject event through the API pipeline
                event = message.get("event", {})
                await _inject_event_through_session(event, host_id, manager)

                # Broadcast updated graph state
                summary = await _get_dashboard_summary(manager, host_id)
                await websocket.send_text(json.dumps({"type": "update", "data": summary}))

            elif msg_type == "get_summary":
                manager = _get_manager()
                summary = await _get_dashboard_summary(manager, host_id)
                await websocket.send_text(json.dumps({"type": "summary", "data": summary}))

    except WebSocketDisconnect:
        pass


async def _get_dashboard_summary(manager, host_id: str) -> dict:
    """Get dashboard summary for a host."""
    from fastapi import FastAPI
    from sqlalchemy import insert
    from sqlalchemy.ext.asyncio import AsyncSession
    from sqlalchemy.future import select as async_select
    from uuid import UUID
    from datetime import datetime as dt

    st = manager.get_state(host_id)

    # Get MITRE matches if there are events
    matches = []
    if st.events:
        from ai.mitre_mapping.mapping_engine import MitreMapper
        matches = MitreMapper().map_events(ATTACK_EVENTS, st.graph)

    bundle = _get_evidence_extractor().extract(st.graph, matches)
    narrative = _get_template_narrator().narrate(bundle) if st.events else "Listening for active kernel syscalls and process activity on host..."
    timeline = _get_attack_narrative_generator().generate_timeline(st.events)
    timeline_summary = _get_attack_narrative_generator().generate_summary(timeline)
    heatmap_engine = _get_threat_heatmap_engine()
    heatmap_json = heatmap_engine.to_dashboard_json(st.threat_scores)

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
            "id": f"{u}->>v:{k}",
            "source": str(u),
            "target": str(v),
            "relation": data.get("relation", "linked"),
            "weight": round(float(data.get("weight", 1.0)), 2),
        })

    from ai.mitre_mapping.mapping_engine import MitreMapper as _MitreMapper
    mitre_list = [
        {
            "technique_id": m.technique.technique_id,
            "name": m.technique.name,
            "tactic": m.technique.tactic,
            "confidence": round(m.confidence * 100, 1),
            "description": m.rationale or f"Kill-chain phase: {m.technique.tactic}",
            "evidence": [f"Event ID {eid}" for eid in getattr(m, "evidence_event_ids", [])] or [m.rationale],
        }
        for m in matches
    ]

    return {
        "host_id": st.host_id,
        "host_mode": host_id,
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
    host_uuid = UUID(host_id_val) if isinstance(host_id_val, str) else host_id_val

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