"""Bounded TTL/LRU identity cache for at-least-once telemetry delivery."""
from __future__ import annotations

from collections import OrderedDict
import time
from typing import Any


class EventDeduplicator:
    def __init__(self, max_entries: int = 100_000, ttl_seconds: float = 3600.0):
        self.max_entries = max(1, max_entries)
        self.ttl_seconds = max(1.0, ttl_seconds)
        self._items: OrderedDict[str, tuple[float, Any]] = OrderedDict()

    def _prune(self, now: float) -> None:
        while self._items:
            event_id, (seen_at, _) = next(iter(self._items.items()))
            if now - seen_at <= self.ttl_seconds and len(self._items) <= self.max_entries:
                break
            self._items.pop(event_id, None)

    def get(self, event_id: str) -> Any | None:
        now = time.monotonic()
        self._prune(now)
        item = self._items.get(event_id)
        if item is None:
            return None
        self._items.move_to_end(event_id)
        self._items[event_id] = (now, item[1])
        return item[1]

    def contains(self, event_id: str) -> bool:
        return self.get(event_id) is not None

    def remember(self, event_id: str, value: Any = True) -> None:
        now = time.monotonic()
        self._prune(now)
        self._items[event_id] = (now, value)
        self._items.move_to_end(event_id)
        self._prune(now)

    def __len__(self) -> int:
        self._prune(time.monotonic())
        return len(self._items)

    def clear(self) -> None:
        self._items.clear()
