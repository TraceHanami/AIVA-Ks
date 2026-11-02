"""Small in-memory metrics for the live ingestion pipeline."""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from threading import Lock


class PipelineMetrics:
    def __init__(self, window_seconds: int = 60):
        self._window_seconds = window_seconds
        self._events: deque[float] = deque()
        self._lock = Lock()
        self._consumer_lag = 0
        self._consumer_connected = False
        self._dropped_events = 0
        self._invalid_events = 0
        self._dead_lettered_events = 0
        self._dead_letter_failures = 0
        self._queue_full_drops = 0
        self._collector_queue_full_drops = 0
        self._collector_dropped_events = 0
        self._kernel_ringbuf_lost: int | None = None
        self._collector_metrics_at: float | None = None

    def event_processed(self) -> None:
        now = datetime.now(timezone.utc).timestamp()
        with self._lock:
            self._events.append(now)
            self._prune(now)

    def event_dropped(self) -> None:
        with self._lock:
            self._dropped_events += 1

    def set_consumer_lag(self, lag: int) -> None:
        with self._lock:
            self._consumer_lag = max(0, int(lag))

    def set_consumer_connected(self, connected: bool) -> None:
        with self._lock:
            self._consumer_connected = bool(connected)

    def invalid_event(self) -> None:
        with self._lock:
            self._invalid_events += 1

    def dead_lettered(self) -> None:
        with self._lock:
            self._dead_lettered_events += 1

    def dead_letter_failed(self) -> None:
        with self._lock:
            self._dead_letter_failures += 1

    def queue_full_drop(self) -> None:
        with self._lock:
            self._queue_full_drops += 1
            self._dropped_events += 1

    def set_collector_metrics(self, values: dict) -> None:
        with self._lock:
            self._collector_queue_full_drops = max(0, int(values.get("queue_full_drops", 0)))
            self._collector_dropped_events = max(0, int(values.get("dropped_events", 0)))
            self._kernel_ringbuf_lost = max(0, int(values.get("kernel_ringbuf_lost", 0)))
            self._collector_metrics_at = datetime.now(timezone.utc).timestamp()

    def snapshot(self) -> dict[str, int | float | bool | None]:
        now = datetime.now(timezone.utc).timestamp()
        with self._lock:
            self._prune(now)
            return {
                "events_per_sec": round(len(self._events) / self._window_seconds, 3),
                "consumer_lag": self._consumer_lag,
                "consumer_connected": self._consumer_connected,
                "dropped_events": self._dropped_events,
                "invalid_events": self._invalid_events,
                "dead_lettered_events": self._dead_lettered_events,
                "dead_letter_failures": self._dead_letter_failures,
                "queue_full_drops": self._queue_full_drops + self._collector_queue_full_drops,
                "collector_dropped_events": self._collector_dropped_events,
                "kernel_ringbuf_lost": self._kernel_ringbuf_lost,
                "collector_metrics_age_seconds": (
                    None if self._collector_metrics_at is None else
                    max(0, int(now - self._collector_metrics_at))
                ),
            }

    def _prune(self, now: float) -> None:
        cutoff = now - self._window_seconds
        while self._events and self._events[0] < cutoff:
            self._events.popleft()
