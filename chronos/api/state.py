"""
CHRONOS API — System State & Engine Manager.

Manages in-memory security graph states for live host and test attack hosts.
"""
from __future__ import annotations

import socket
import uuid
from datetime import datetime, timezone
from typing import Any

from chronos.intelligence.threat_intel import ThreatIntelEngine
from chronos.investigation.case_workspace import CaseService
from chronos.investigation.replay_engine import ReplayService
from chronos.research.causality_engine import BehavioralGraph
from chronos.research.explainability.evidence import EvidenceExtractor
from chronos.research.explainability.narrator import AttackNarrativeGenerator, TemplateNarrator
from chronos.research.mitre_intelligence import MitreMapper
from chronos.research.threat_heatmap import ThreatHeatmapEngine
from chronos.research.ueba_engine import UebaEngine
from chronos.response.policy_engine import PolicyEngine
from chronos.response.audit import append_audit_record
from chronos.response.policy_engine import ActionType
from chronos.response.process_identity import capture_process_identity
from chronos.sensors.metrics import PipelineMetrics
from chronos.sensors.event_identity import stable_event_id
from chronos.sensors.event_dedup import EventDeduplicator
from chronos.config.settings import get_settings

from chronos.research.demo_data import ATTACK_EVENTS, BENIGN_EVENTS, HOST

threat_intel = ThreatIntelEngine()
ueba = UebaEngine()
case_service = CaseService()
replay_service = ReplayService()


class SecurityState:
    def __init__(self, host_id: str = HOST, asset_type: str = "WORKSTATION"):
        self.host_id = host_id
        self.asset_type = asset_type
        self.graph = BehavioralGraph(host_id, asset_type=asset_type)
        self.events: list[dict[str, Any]] = []
        self._seen_event_ids = EventDeduplicator()
        self.intent_prediction: dict[str, Any] | None = None
        self.mitre_matches: list[Any] = []
        self.threat_scores: dict[str, float] = {}
        self.pending_actions: list[dict[str, Any]] = []
        self.audit_log: list[dict[str, Any]] = []
        self._unsupported_audit_keys: set[str] = set()
        self.chat_history: list[dict[str, Any]] = [
            {
                "id": str(uuid.uuid4()),
                "role": "assistant",
                "content": "CHRONOS Copilot initialized. I can explain kernel syscall anomalies, MITRE ATT&CK kill-chain mapping, graph blast radiuses, and policy containment actions.",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        ]
        self.reset_to_demo()

    def reset_to_demo(self):
        self.graph = BehavioralGraph(self.host_id, asset_type=self.asset_type)
        self.events = [dict(e) for e in (ATTACK_EVENTS + BENIGN_EVENTS)]
        self._seen_event_ids = EventDeduplicator()
        for event in self.events:
            self._seen_event_ids.remember(stable_event_id(event))
        self.pending_actions = []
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

        existing = {
            (action["policy_name"], action["action_type"], repr(sorted(action["target"].items())))
            for action in self.pending_actions
        }
        for act in evaluated_actions:
            key = (act.policy_name, act.action_type.value, repr(sorted(act.target.items())))
            if key in existing:
                continue
            action_id = str(uuid.uuid4())
            is_unsupported = act.status == "unsupported"
            action_target = dict(act.target)
            if act.action_type == ActionType.ISOLATE_PROCESS and action_target.get("pid") is not None:
                action_target["process_identity"] = capture_process_identity(int(action_target["pid"]))
            action_record = {
                "action_id": action_id,
                "policy_name": act.policy_name,
                "action_type": act.action_type.value,
                "target": action_target,
                "mode": act.mode.value,
                "supported": not is_unsupported,
                "requires_approval": (act.mode.value == "recommend" and not is_unsupported),
                "status": (
                    "unsupported" if is_unsupported else
                    "pending_approval" if act.status == "awaiting_approval" else "pending"
                ),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self.pending_actions.append(action_record)
            if is_unsupported:
                audit_key = f"{act.policy_name}:{act.action_type.value}:{repr(sorted(act.target.items()))}"
                if audit_key not in self._unsupported_audit_keys:
                    append_audit_record(self.audit_log, {
                        "id": str(uuid.uuid4()),
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "actor": "system",
                        "action_id": action_id,
                        "action_type": act.action_type.value,
                        "target": action_target,
                        "status": "UNSUPPORTED",
                        "details": "Policy action has no executor capability and is not executable.",
                    })
                    self._unsupported_audit_keys.add(audit_key)
            existing.add(key)

    def add_event(self, event: dict[str, Any]):
        normalized = dict(event)
        if "syscall" not in normalized:
            normalized["syscall"] = normalized.get("event_type", "execve").replace("sys_enter_", "")
        if "host_id" not in normalized:
            normalized["host_id"] = self.host_id
        normalized["event_id"] = stable_event_id(normalized)
        if self._seen_event_ids.contains(normalized["event_id"]):
            return False
        if "time" not in normalized:
            normalized["time"] = normalized.get("timestamp", datetime.now(timezone.utc).isoformat())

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

        normalized = threat_intel.enrich_event(normalized)
        self._seen_event_ids.remember(normalized["event_id"])
        self.events.append(normalized)
        max_events = max(1, get_settings().EVENT_MAX_IN_MEMORY)
        if len(self.events) > max_events:
            del self.events[:-max_events]
        self.graph.ingest_event(normalized)
        self.graph.propagate_risk()
        self.recompute()
        return True

    def persistence_snapshot(self) -> dict[str, Any]:
        return {
            "events": self.events,
            "pending_actions": self.pending_actions,
            "intent_prediction": self.intent_prediction,
        }

    def restore_snapshot(self, graph_json: dict[str, Any], state_json: dict[str, Any]) -> None:
        self.graph = BehavioralGraph(self.host_id, asset_type=self.asset_type)
        for node in graph_json.get("nodes", []):
            node_data = dict(node)
            node_id = node_data.pop("id")
            node_type = node_data.pop("type", "unknown")
            self.graph.g.add_node(node_id, type=node_type, **node_data)
        for edge in graph_json.get("edges", []):
            edge_data = dict(edge)
            source, target = edge_data.pop("source"), edge_data.pop("target")
            relation = edge_data.pop("relation", "linked")
            self.graph.g.add_edge(source, target, key=relation, relation=relation, **edge_data)
        self.events = list(state_json.get("events", []))
        self.pending_actions = list(state_json.get("pending_actions", []))
        self.intent_prediction = state_json.get("intent_prediction")
        self._seen_event_ids.clear()
        for event in self.events:
            event_id = stable_event_id(event)
            self._seen_event_ids.remember(event_id)
            self.graph._seen_event_ids.remember(event_id)
        self.mitre_matches = MitreMapper().map_events(self.events, self.graph)
        self.threat_scores = ThreatHeatmapEngine().compute(self.graph)


class SecurityEngineManager:
    def __init__(self):
        self.pipeline_metrics = PipelineMetrics()
        self.live_host_id = socket.gethostname()
        self.test_host_id = "test-host"

        self.test_state = SecurityState(host_id=self.test_host_id, asset_type="DOMAIN_CONTROLLER")
        self.test_state.reset_to_demo()

        self.live_state = SecurityState(host_id=self.live_host_id, asset_type="WORKSTATION")
        self.live_state.events = []
        self.live_state.graph = BehavioralGraph(self.live_host_id)

    def get_state(self, host_mode: str = "live") -> SecurityState:
        if host_mode == "test":
            return self.test_state
        return self.live_state


manager = SecurityEngineManager()
