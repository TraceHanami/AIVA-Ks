"""Short-lived, origin-bound, single-use WebSocket ticket fallback store."""
from __future__ import annotations

from dataclasses import dataclass
import secrets
import threading
import time


@dataclass(frozen=True)
class Ticket:
    username: str
    role: str
    origin: str
    expires_at: float


class TicketRegistry:
    def __init__(self, capacity: int = 10_000):
        self.capacity = capacity
        self._tickets: dict[str, Ticket] = {}
        self._lock = threading.Lock()

    def issue(self, username: str, role: str, origin: str, ttl: int = 20) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._tickets = {key: value for key, value in self._tickets.items() if value.expires_at > now}
            if len(self._tickets) >= self.capacity:
                self._tickets.pop(next(iter(self._tickets)))
            self._tickets[token] = Ticket(username, role, origin, now + ttl)
        return token

    def consume(self, token: str, origin: str, now: float | None = None) -> Ticket | None:
        current = time.time() if now is None else now
        with self._lock:
            ticket = self._tickets.get(token)
            if ticket is None or ticket.expires_at <= current or ticket.origin != origin:
                return None
            self._tickets.pop(token, None)
            return ticket


ticket_registry = TicketRegistry()
