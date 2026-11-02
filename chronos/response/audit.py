"""Append-only in-memory audit hash-chain helpers."""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

GENESIS_HASH = "0" * 64


def _record_hash(record: dict[str, Any]) -> str:
    payload = {key: value for key, value in record.items() if key != "hash"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def append_audit_record(log: list[dict[str, Any]], record: dict[str, Any]) -> dict[str, Any]:
    """Copy and append a record linked to the previous entry."""
    entry = copy.deepcopy(record)
    entry["previous_hash"] = log[-1]["hash"] if log else GENESIS_HASH
    entry["hash"] = _record_hash(entry)
    log.append(entry)
    return entry


def verify_audit_chain(log: list[dict[str, Any]]) -> bool:
    previous = GENESIS_HASH
    for entry in log:
        if entry.get("previous_hash") != previous:
            return False
        if entry.get("hash") != _record_hash(entry):
            return False
        previous = entry["hash"]
    return True
