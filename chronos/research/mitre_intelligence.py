"""Data-driven ATT&CK heuristics. Rules are prototypes, not validated detections."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft7Validator
import yaml


@dataclass
class Technique:
    technique_id: str
    name: str
    tactic: str
    kill_chain_order: int


@dataclass
class TechniqueMatch:
    technique: Technique
    confidence: float
    evidence_event_ids: list[int | str] = field(default_factory=list)
    rationale: str = ""


RULES_DIR = Path(__file__).with_name("rules")


@lru_cache(maxsize=1)
def load_rules() -> list[dict]:
    schema = json.loads((RULES_DIR / "rule.schema.json").read_text())
    rules = yaml.safe_load((RULES_DIR / "mitre_rules.yaml").read_text())
    Draft7Validator(schema).validate(rules)
    return rules["rules"]


TECHNIQUE_KB = {
    rule["technique_id"]: Technique(
        rule["technique_id"], rule["name"], rule["tactic"], rule["kill_chain_order"]
    ) for rule in load_rules()
}


def _matches(event: dict, selector: dict) -> bool:
    args = event.get("args") or {}
    features = event.get("features") or {}
    for key, expected in selector.items():
        if key == "syscall" and event.get("syscall") not in expected:
            return False
        if key == "comm_in" and (event.get("comm") or "").lower() not in expected:
            return False
        if key == "filename_contains" and not any(
            token in str(args.get("filename", event.get("target_path", ""))).lower()
            for token in expected
        ):
            return False
        if key == "dport_in" and args.get("dport") not in expected:
            return False
        if key == "bytes_gt" and int(args.get("bytes", args.get("length", 0)) or 0) <= expected:
            return False
        if key == "rwx" and not (
            features.get("rwx_mprotect_flag") or
            (event.get("syscall") == "mprotect" and int(args.get("prot_flags", 0)) & 6 == 6)
        ):
            return False
        if key == "write_flag" and not (int(args.get("flags", args.get("prot_flags", 0)) or 0) & expected):
            return False
    return True


class MitreMapper:
    """Evaluate small, schema-validated event selectors from YAML rules."""

    def map_events(self, events: list[dict], graph) -> list[TechniqueMatch]:
        matches = []
        for rule in load_rules():
            for variant in rule["variants"]:
                selectors = variant.get("all_of", [variant.get("selector", {})])
                selected = [event for event in events
                            if any(_matches(event, selector) for selector in selectors)]
                if any(not any(_matches(event, selector) for event in selected)
                       for selector in selectors):
                    continue
                if len(selected) < variant.get("min_events", 1):
                    continue
                if variant.get("same_pid") and len({event.get("pid") for event in selected}) != 1:
                    continue
                matches.append(TechniqueMatch(
                    TECHNIQUE_KB[rule["technique_id"]], variant["confidence"],
                    [event.get("event_id", 0) for event in selected], variant["rationale"],
                ))
        best: dict[str, TechniqueMatch] = {}
        for match in matches:
            key = match.technique.technique_id
            if key not in best or match.confidence > best[key].confidence:
                best[key] = match
        return sorted(best.values(), key=lambda item: item.technique.kill_chain_order)

    def build_kill_chain(self, matches: list[TechniqueMatch]) -> list[TechniqueMatch]:
        return sorted(matches, key=lambda match: match.technique.kill_chain_order)
