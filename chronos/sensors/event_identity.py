"""Stable identity for telemetry events from native and legacy producers."""
from __future__ import annotations

import hashlib
import json
from typing import Any


def stable_event_id(event: dict[str, Any]) -> str:
    """Preserve collector IDs; otherwise hash canonical event content deterministically."""
    supplied = event.get("event_id")
    if supplied is not None and str(supplied):
        return str(supplied)
    canonical = {key: value for key, value in event.items() if key != "event_id"}
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()
