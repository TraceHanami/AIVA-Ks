"""
AIVA-KS AI Feature Bridge.

Bridges the feature extraction pipeline (ai/feature_extraction) with the
intent prediction model (ai/intent_prediction).

The feature extractor computes 5 real-time behavioral features from
incoming events. The intent predictor expects 11 hand-engineered features
derived from the behavioral graph + extracted features.

This module synthesizes the full 11-dimensional feature vector from:
  - Extractor features (real-time, per-process)
  - Behavioral graph risk metrics (global, per-host)
  - MITRE mapping confidence (technique detection status)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any

import numpy as np


@dataclass
class FeatureVector:
    """11-dimensional feature vector for intent prediction."""
    max_node_risk: float = 0.0
    mean_node_risk: float = 0.0
    injects_edge_count: int = 0
    rwx_mprotect_count: int = 0
    credential_file_access_count: int = 0
    file_write_bytes_rate: float = 0.0
    distinct_outbound_targets: int = 0
    process_lifespan_s: float = 0.0
    syscall_rate_overall: float = 0.0
    child_process_count: int = 0
    rwx_mprotect_flag: bool = False

    def to_array(self) -> np.ndarray:
        """Convert to numpy array matching FEATURE_NAMES order."""
        return np.array([
            self.max_node_risk,
            self.mean_node_risk,
            float(self.injects_edge_count),
            float(self.rwx_mprotect_count),
            float(self.credential_file_access_count),
            self.file_write_bytes_rate,
            float(self.distinct_outbound_targets),
            self.process_lifespan_s,
            self.syscall_rate_overall,
            float(self.child_process_count),
            float(self.rwx_mprotect_flag),
        ])

    @classmethod
    def from_extractor_and_graph(
        cls,
        extractor_features: Dict[str, Any],
        graph,
        mitre_matches: list,
    ) -> "FeatureVector":
        """
        synthsize a full FeatureVector from extractor features + behavioral graph
        + MITRE mapping results.

        This is the key bridge: the extractor provides real-time per-process features,
        while the graph provides global graph-theoretic metrics that the predictor
        was trained on.
        """
        # Initialize from defaults
        fv = cls()

        # Direct mapper from extractor features
        if "rwx_mprotect_flag" in extractor_features:
            fv.rwx_mprotect_flag = extractor_features["rwx_mprotect_flag"]

        if "file_modification_rate_bps" in extractor_features:
            fv.file_write_bytes_rate = extractor_features["file_modification_rate_bps"]

        if "network_burst_score" in extractor_features:
            # Map network burst score to distinct_outbound_targets
            # Burst score is count of distinct (daddr, dport) pairs in last 10s
            fv.distinct_outbound_targets = int(extractor_features["network_burst_score"])

        if "syscall_frequency" in extractor_features:
            # Overall syscall rate
            freq = extractor_features["syscall_frequency"]
            # Take the overall rate (total syscalls / window span)
            if isinstance(freq, dict):
                fv.syscall_rate_overall = freq.get("overall", 0.0)
            else:
                fv.syscall_rate_overall = freq

        if "process_lifespan_s" in extractor_features:
            fv.process_lifespan_s = extractor_features["process_lifespan_s"]

        # Derive from behavioral graph (these require graph construction)
        # max_node_risk: highest risk node in the graph
        if graph and hasattr(graph, 'g') and graph.g.nodes:
            fv.max_node_risk = max(
                (d.get("risk", 0.0) for _, d in graph.g.nodes(data=True)),
                default=0.0,
            )

        # mean_node_risk: average risk across all nodes
        if graph and hasattr(graph, 'g') and graph.g.nodes:
            node_risks = [d.get("risk", 0.0) for _, d in graph.g.nodes(data=True)]
            if node_risks:
                fv.mean_node_risk = sum(node_risks) / len(node_risks)

        # injects_edge_count: count edges with relation 'injects'
        if graph and hasattr(graph, 'g') and graph.g.edges:
            inj_count = sum(
                1 for _, _, d in graph.g.edges(data=True)
                if d.get("relation") == "injects"
            )
            fv.injects_edge_count = inj_count

        # rwx_mprotect_count: count of mprotect events with RWX flag
        if graph and hasattr(graph, 'g') and graph.g.nodes:
            # Count nodes of type MemoryRegion with suspicious flag
            mem_nodes = [
                d for _, d in graph.g.nodes(data=True)
                if d.get("type") == "MemoryRegion"
            ]
            fv.rwx_mprotect_count = sum(
                1 for n in mem_nodes
                if n.get("suspicious", False)
            )

        # credential_file_access_count: from MITRE matches T1003
        if mitre_matches:
            for match in mitre_matches:
                if match.technique.technique_id == "T1003":
                    # Count evidence events that are open/read of sensitive files
                    fv.credential_file_access_count = len(match.evidence_event_ids)

        # child_process_count: count of fork/clone edges
        if graph and hasattr(graph, 'g') and graph.g.edges:
            child_count = sum(
                1 for _, _, d in graph.g.edges(data=True)
                if d.get("relation") in ("creates",)
            )
            # Further filter to actual child processes
            fv.child_process_count = child_count

        return fv

    @classmethod
    def from_event_batch(
        cls,
        events: list,
        graph,
        mitre_matches: list,
    ) -> "FeatureVector":
        """
        Build FeatureVector from an event batch (for batch prediction).
        """
        # Extract features from events using the extractor logic
        from ai.feature_extraction.extractor import FeatureExtractor

        extractor = FeatureExtractor()
        extracted_features: Dict[str, Any] = {}

        for event in events:
            enriched = extractor.process_event(event)
            # Merge features (later events can update earlier ones)
            for k, v in enriched.get("features", {}).items():
                extracted_features[k] = v

        return cls.from_extractor_and_graph(extracted_features, graph, mitre_matches)


def predict_intent(
    feature_vector: FeatureVector,
    model_path: str = "ai/intent_prediction/model_artifacts/baseline_gbt.joblib",
) -> Optional[tuple]:
    """
    Run intent prediction on a feature vector.

    Returns (intent_class, confidence) or None if model not available.
    """
    import joblib

    try:
        data = joblib.load(model_path)
        model = data["model"]
        label_encoder = data["label_encoder"]
    except (FileNotFoundError, KeyError, ImportError):
        return None

    # Convert feature vector to model input format
    import numpy as np
    x = feature_vector.to_array().reshape(1, -1)

    proba = model.predict_proba(x)[0]
    idx = np.argmax(proba)
    intent_class = label_encoder.classes_[idx]
    confidence = float(proba[idx])

    return intent_class, confidence