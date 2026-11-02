"""Unit tests for CHRONOS MITRE ATT&CK Intelligence Mapper."""
import pytest
from chronos.research.causality_engine import BehavioralGraph
from chronos.research.mitre_intelligence import MitreMapper, load_rules
from chronos.research.demo_data import ATTACK_EVENTS, BENIGN_EVENTS, HOST
from scripts.evaluate_replay import run
from pathlib import Path


def test_mitre_signature_matching():
    graph = BehavioralGraph(HOST)
    for event in ATTACK_EVENTS:
        graph.ingest_event(event)
    mapper = MitreMapper()
    matches = mapper.map_events(ATTACK_EVENTS, graph)
    technique_ids = {m.technique.technique_id for m in matches}

    assert "T1055" in technique_ids  # Process Injection
    assert "T1003" in technique_ids  # Credential Access


def test_mitre_ignores_benign_events():
    graph = BehavioralGraph(HOST)
    for event in BENIGN_EVENTS:
        graph.ingest_event(event)
    mapper = MitreMapper()
    matches = mapper.map_events(BENIGN_EVENTS, graph)
    technique_ids = {m.technique.technique_id for m in matches}

    assert "T1055" not in technique_ids
    assert "T1003" not in technique_ids


def test_rules_are_loaded_from_validated_yaml_and_c2_requires_process_context():
    assert len(load_rules()) >= 6
    events = [{
        "event_id": "port-only", "pid": 100, "comm": "unknown",
        "syscall": "connect", "args": {"dport": 443},
    }]
    assert "T1071" not in {
        match.technique.technique_id for match in MitreMapper().map_events(events, None)
    }
    events[0]["comm"] = "curl"
    assert "T1071" in {
        match.technique.technique_id for match in MitreMapper().map_events(events, None)
    }


def test_replay_evaluation_reports_only_synthetic_metrics():
    root = Path(__file__).resolve().parents[2]
    report = run(root / "datasets/manifest.json", root / "evaluation/thresholds.json")
    assert report["data_type"] == "synthetic"
    assert report["intent_model_accuracy"] is None
    assert all(row["coverage"] == 1 for row in report["results"])
