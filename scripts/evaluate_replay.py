#!/usr/bin/env python3
"""Replay schema-conforming JSONL fixtures and emit measured detection metrics."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from chronos.research.mitre_intelligence import MitreMapper
from chronos.sensors.kafka_consumer import decode_and_validate_event


def load_events(path: Path) -> list[dict]:
    events = []
    for line_number, line in enumerate(path.read_text().splitlines(), 1):
        if line.strip():
            try:
                events.append(decode_and_validate_event(line.encode()))
            except Exception as exc:
                raise ValueError(f"{path}:{line_number}: invalid event ({type(exc).__name__})") from exc
    return events


def run(manifest_path: Path, thresholds_path: Path) -> dict:
    manifest = json.loads(manifest_path.read_text())
    thresholds = json.loads(thresholds_path.read_text())
    mapper = MitreMapper()

    def evaluate(case: dict) -> tuple[set[str], dict[str, float]]:
        events = load_events(manifest_path.parent / case["file"])
        found: set[str] = set()
        latencies: dict[str, float] = {}
        start = datetime.fromisoformat(events[0]["time"].replace("Z", "+00:00")) if events else None
        for index in range(len(events)):
            for match in mapper.map_events(events[:index + 1], None):
                technique = match.technique.technique_id
                if match.confidence < thresholds["minimum_confidence"].get(technique, 0.6):
                    continue
                if technique not in found:
                    found.add(technique)
                    when = datetime.fromisoformat(events[index]["time"].replace("Z", "+00:00"))
                    latencies[technique] = max(0.0, (when - start).total_seconds()) if start else 0.0
        return found, latencies

    benign_results = [(case, *evaluate(case)) for case in manifest["benign"]]
    attack_results = [(case, *evaluate(case)) for case in manifest["attacks"]]
    techniques = sorted({case["technique_id"] for case in manifest["attacks"]})
    rows = []
    for technique in techniques:
        attack_cases = [result for result in attack_results if result[0]["technique_id"] == technique]
        detected = sum(technique in result[1] for result in attack_cases)
        false_positives = sum(technique in result[1] for result in benign_results)
        latency_values = [result[2][technique] for result in attack_cases if technique in result[2]]
        coverage = detected / len(attack_cases) if attack_cases else 0.0
        fpr = false_positives / len(benign_results) if benign_results else 0.0
        rows.append({
            "technique_id": technique, "attack_scenarios": len(attack_cases),
            "detected_scenarios": detected, "coverage": coverage,
            "benign_scenarios": len(benign_results), "false_positive_scenarios": false_positives,
            "false_positive_rate": fpr,
            "mean_detection_latency_seconds": sum(latency_values) / len(latency_values) if latency_values else None,
        })
    return {
        "data_type": manifest.get("data_type", "unspecified"),
        "method": "event-time first-match latency; scenario-level coverage and false-positive rate",
        "intent_model_accuracy": None,
        "intent_model_accuracy_note": "not measured: no non-synthetic labeled intent dataset is present",
        "results": rows,
        "thresholds": thresholds,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=ROOT / "datasets/manifest.json")
    parser.add_argument("--thresholds", type=Path, default=ROOT / "evaluation/thresholds.json")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--markdown-out", type=Path)
    args = parser.parse_args()
    report = run(args.manifest, args.thresholds)
    markdown = ["# Replay evaluation results", "", f"Data: **{report['data_type']}**", "",
                "| Technique | Coverage | False-positive rate | Mean detection latency (s) |",
                "|---|---:|---:|---:|"]
    for row in report["results"]:
        latency = "n/a" if row["mean_detection_latency_seconds"] is None else f"{row['mean_detection_latency_seconds']:.2f}"
        markdown.append(f"| {row['technique_id']} | {row['coverage']:.3f} | {row['false_positive_rate']:.3f} | {latency} |")
    markdown.extend(["", "Intent-model accuracy: **not measured** (no non-synthetic labeled dataset).", ""])
    json_text = json.dumps(report, indent=2) + "\n"
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json_text)
    if args.markdown_out:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text("\n".join(markdown))
    print(json_text, end="")
    for row in report["results"]:
        if row["coverage"] < report["thresholds"]["minimum_coverage"]:
            raise SystemExit(f"coverage regression for {row['technique_id']}")
        if row["false_positive_rate"] > report["thresholds"]["maximum_false_positive_rate"]:
            raise SystemExit(f"false-positive regression for {row['technique_id']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
