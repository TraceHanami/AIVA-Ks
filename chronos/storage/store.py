"""Async PostgreSQL persistence for events and investigation control-plane state."""
from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import desc, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from chronos.response.audit import GENESIS_HASH, _record_hash, verify_audit_chain
from chronos.storage.models import (
    AuditEntry, CaseRecord, GraphSnapshot, RateLimitState,
    ResponseActionRecord, TelemetryEvent, TelemetryEventID, TokenRevocation,
    WebSocketTicket,
)


class PostgresStore:
    def __init__(self, url: str):
        self.engine = create_async_engine(url, pool_pre_ping=True)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    async def close(self) -> None:
        await self.engine.dispose()

    async def persist_event(self, event: dict[str, Any]) -> bool:
        occurred_at = datetime.fromisoformat(str(event["time"]).replace("Z", "+00:00"))
        event_id = str(event["event_id"])
        async with self.sessions.begin() as session:
            result = await session.execute(
                insert(TelemetryEventID).values(event_id=event_id, occurred_at=occurred_at)
                .on_conflict_do_nothing(index_elements=[TelemetryEventID.event_id])
            )
            if result.rowcount == 0:
                return False
            session.add(TelemetryEvent(
                occurred_at=occurred_at, event_id=event_id,
                host_id=str(event.get("host_id", "unknown")), payload=event,
            ))
            await session.execute(text(
                "DELETE FROM telemetry_event_ids WHERE occurred_at < now() - INTERVAL '90 days'"
            ))
        return True

    async def persist_event_snapshot(self, event: dict[str, Any], state: Any) -> bool:
        occurred_at = datetime.fromisoformat(str(event["time"]).replace("Z", "+00:00"))
        async with self.sessions.begin() as session:
            result = await session.execute(
                insert(TelemetryEventID).values(event_id=event["event_id"], occurred_at=occurred_at)
                .on_conflict_do_nothing(index_elements=[TelemetryEventID.event_id])
            )
            if result.rowcount == 0:
                return False
            session.add(TelemetryEvent(
                occurred_at=occurred_at, event_id=event["event_id"],
                host_id=state.host_id, payload=event,
            ))
            await session.execute(text(
                "DELETE FROM telemetry_event_ids WHERE occurred_at < now() - INTERVAL '90 days'"
            ))
            graph = state.graph.to_json()
            risk = max((float(data.get("risk", 0)) for _, data in state.graph.g.nodes(data=True)), default=0.0)
            session.add(GraphSnapshot(
                host_id=state.host_id, graph_json=graph,
                state_json=state.persistence_snapshot(), risk_score=risk,
            ))
            for action in state.pending_actions:
                await session.execute(insert(ResponseActionRecord).values(
                    action_id=action["action_id"], host_id=state.host_id,
                    status=action["status"], payload=action,
                    updated_at=datetime.now(timezone.utc),
                ).on_conflict_do_update(
                    index_elements=[ResponseActionRecord.action_id],
                    set_={"status": action["status"], "payload": action,
                          "updated_at": datetime.now(timezone.utc)},
                ))
            await session.execute(text(
                "DELETE FROM graph_snapshots WHERE host_id=:host_id "
                "AND snapshot_id < (SELECT max(snapshot_id) FROM graph_snapshots WHERE host_id=:host_id)"
            ), {"host_id": state.host_id})
        await self.persist_audit_records(state.audit_log)
        return True

    async def persist_audit_records(self, records: list[dict[str, Any]]) -> None:
        """Append locally generated audit entries once, rebuilding DB chain links."""
        async with self.sessions() as session:
            existing = set((await session.execute(select(AuditEntry.entry_id))).scalars().all())
        for record in records:
            if str(record.get("id", "")) not in existing:
                await self.append_audit({key: value for key, value in record.items()
                                         if key not in {"previous_hash", "hash"}})

    async def has_event(self, event_id: str) -> bool:
        async with self.sessions() as session:
            return await session.get(TelemetryEventID, event_id) is not None

    async def save_snapshot(self, host_id: str, graph: dict, state: dict, risk: float) -> None:
        async with self.sessions.begin() as session:
            session.add(GraphSnapshot(host_id=host_id, graph_json=graph, state_json=state, risk_score=risk))

    async def latest_snapshot(self, host_id: str) -> dict[str, Any] | None:
        async with self.sessions() as session:
            result = await session.execute(
                select(GraphSnapshot).where(GraphSnapshot.host_id == host_id)
                .order_by(desc(GraphSnapshot.created_at), desc(GraphSnapshot.snapshot_id)).limit(1)
            )
            row = result.scalar_one_or_none()
            if row is None:
                return None
            return {"graph": row.graph_json, "state": row.state_json, "risk": row.risk_score}

    async def latest_snapshots(self) -> dict[str, dict[str, Any]]:
        async with self.sessions() as session:
            rows = (await session.execute(text("""
                SELECT DISTINCT ON (host_id) host_id, graph_json, state_json, risk_score
                FROM graph_snapshots ORDER BY host_id, created_at DESC, snapshot_id DESC
            """))).mappings().all()
            return {row["host_id"]: {
                "graph": row["graph_json"], "state": row["state_json"], "risk": row["risk_score"],
            } for row in rows}

    async def save_case(self, case_id: str, payload: dict[str, Any]) -> None:
        async with self.sessions.begin() as session:
            await session.execute(insert(CaseRecord).values(
                case_id=case_id, updated_at=datetime.now(timezone.utc), payload=payload,
            ).on_conflict_do_update(
                index_elements=[CaseRecord.case_id],
                set_={"updated_at": datetime.now(timezone.utc), "payload": payload},
            ))

    async def load_cases(self) -> list[dict[str, Any]]:
        async with self.sessions() as session:
            rows = (await session.execute(select(CaseRecord))).scalars().all()
            return [row.payload for row in rows]

    async def save_action(self, action_id: str, host_id: str, payload: dict[str, Any]) -> None:
        async with self.sessions.begin() as session:
            await session.execute(insert(ResponseActionRecord).values(
                action_id=action_id, host_id=host_id, status=payload["status"], payload=payload,
                updated_at=datetime.now(timezone.utc),
            ).on_conflict_do_update(
                index_elements=[ResponseActionRecord.action_id],
                set_={"status": payload["status"], "payload": payload,
                      "updated_at": datetime.now(timezone.utc)},
            ))

    async def load_actions(self, host_id: str) -> list[dict[str, Any]]:
        async with self.sessions() as session:
            rows = (await session.execute(select(ResponseActionRecord).where(
                ResponseActionRecord.host_id == host_id,
            ))).scalars().all()
            return [{**row.payload, "host_id": row.host_id} for row in rows]

    async def load_action_by_id(self, action_id: str) -> dict[str, Any] | None:
        async with self.sessions() as session:
            row = await session.get(ResponseActionRecord, action_id)
            return ({**row.payload, "host_id": row.host_id} if row else None)

    async def claim_approved_action(self, action_id: str) -> dict[str, Any] | None:
        """Atomically claim one unexpired approval; subsequent claims return None."""
        now = datetime.now(timezone.utc)
        async with self.sessions.begin() as session:
            row = (await session.execute(text("""
                UPDATE response_action_records
                SET status='executing', execution_claimed_at=:now,
                    payload=jsonb_set(payload, '{status}', '"executing"'::jsonb)
                WHERE action_id=:action_id AND status='approved'
                  AND execution_claimed_at IS NULL
                  AND (payload->>'approved_expires_at')::timestamptz > :now
                RETURNING host_id, payload
            """), {"action_id": action_id, "now": now})).mappings().first()
            return ({**row["payload"], "host_id": row["host_id"]} if row else None)

    async def claim_action_rollback(self, action_id: str) -> dict[str, Any] | None:
        now = datetime.now(timezone.utc)
        async with self.sessions.begin() as session:
            row = (await session.execute(text("""
                UPDATE response_action_records
                SET status='rollback_executing', rollback_claimed_at=:now,
                    payload=jsonb_set(payload, '{status}', '"rollback_executing"'::jsonb)
                WHERE action_id=:action_id AND status='executed'
                  AND rollback_claimed_at IS NULL
                RETURNING host_id, payload
            """), {"action_id": action_id, "now": now})).mappings().first()
            return ({**row["payload"], "host_id": row["host_id"]} if row else None)

    async def append_audit(self, record: dict[str, Any]) -> dict[str, Any]:
        """Serialize writers with a transaction advisory lock and append one chain row."""
        async with self.sessions.begin() as session:
            await session.execute(text(
                "SELECT id FROM aiva_audit_chain_lock WHERE id=1 FOR UPDATE"
            ))
            duplicate = (await session.execute(select(AuditEntry).where(
                AuditEntry.entry_id == str(record.get("id", ""))
            ))).scalar_one_or_none()
            if duplicate is not None:
                return dict(duplicate.payload)
            previous = (await session.execute(select(AuditEntry.record_hash)
                        .order_by(desc(AuditEntry.sequence)).limit(1))).scalar_one_or_none()
            entry = dict(record)
            entry["previous_hash"] = previous or GENESIS_HASH
            entry["hash"] = _record_hash(entry)
            occurred = entry.get("timestamp", datetime.now(timezone.utc).isoformat())
            await session.execute(insert(AuditEntry).values(
                entry_id=str(entry["id"]), occurred_at=datetime.fromisoformat(occurred.replace("Z", "+00:00")),
                previous_hash=entry["previous_hash"], record_hash=entry["hash"], payload=entry,
            ))
            return entry

    async def audit_records(self) -> list[dict[str, Any]]:
        async with self.sessions() as session:
            rows = (await session.execute(select(AuditEntry).order_by(AuditEntry.sequence))).scalars().all()
            return [row.payload for row in rows]

    async def audit_integrity(self) -> bool:
        return verify_audit_chain(await self.audit_records())

    async def revoke_token(self, jti: str, expires_at: datetime) -> None:
        async with self.sessions.begin() as session:
            await session.merge(TokenRevocation(jti=jti, expires_at=expires_at))

    async def token_revoked(self, jti: str) -> bool:
        async with self.sessions() as session:
            return await session.get(TokenRevocation, jti) is not None

    async def issue_ws_ticket(self, username: str, role: str, origin: str, ttl_seconds: int = 20) -> str:
        ticket = secrets.token_urlsafe(32)
        ticket_hash = hashlib.sha256(ticket.encode()).hexdigest()
        async with self.sessions.begin() as session:
            session.add(WebSocketTicket(
                ticket_hash=ticket_hash, username=username, role=role, origin=origin,
                expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds),
            ))
        return ticket

    async def consume_ws_ticket(self, ticket: str, origin: str) -> dict[str, str] | None:
        ticket_hash = hashlib.sha256(ticket.encode()).hexdigest()
        now = datetime.now(timezone.utc)
        async with self.sessions.begin() as session:
            row = (await session.execute(
                update(WebSocketTicket).where(
                    WebSocketTicket.ticket_hash == ticket_hash,
                    WebSocketTicket.consumed_at.is_(None),
                    WebSocketTicket.expires_at > now,
                    WebSocketTicket.origin == origin,
                ).values(consumed_at=now).returning(WebSocketTicket.username, WebSocketTicket.role)
            )).one_or_none()
            return {"username": row.username, "role": row.role} if row else None

    async def close_expired_auth_state(self) -> None:
        async with self.sessions.begin() as session:
            await session.execute(text("DELETE FROM token_revocations WHERE expires_at < now()"))
            await session.execute(text("DELETE FROM websocket_tickets WHERE expires_at < now()"))
            await session.execute(text(
                "DELETE FROM rate_limit_state WHERE blocked_until < now() OR "
                "(blocked_until IS NULL AND attempts = '[]'::jsonb)"
            ))

    async def authenticate_user(self, username: str) -> dict[str, Any] | None:
        async with self.sessions() as session:
            row = (await session.execute(text(
                "SELECT username, password_hash, role, active FROM users WHERE username=:username"
            ), {"username": username})).mappings().first()
            return dict(row) if row else None

    async def list_users(self) -> list[dict[str, Any]]:
        async with self.sessions() as session:
            rows = (await session.execute(text(
                "SELECT username, role, active, created_at, last_login_at FROM users ORDER BY username"
            ))).mappings().all()
            return [dict(row) for row in rows]

    async def create_user(self, username: str, password_hash: str, role: str) -> None:
        async with self.sessions.begin() as session:
            await session.execute(text(
                "INSERT INTO users (username, password_hash, role, active) "
                "VALUES (:username, :password_hash, :role, TRUE)"
            ), {"username": username, "password_hash": password_hash, "role": role})

    async def disable_user(self, username: str) -> bool:
        async with self.sessions.begin() as session:
            result = await session.execute(text(
                "UPDATE users SET active=FALSE WHERE username=:username AND active=TRUE"
            ), {"username": username})
            return bool(result.rowcount)

    async def change_password(self, username: str, password_hash: str) -> bool:
        async with self.sessions.begin() as session:
            result = await session.execute(text(
                "UPDATE users SET password_hash=:password_hash WHERE username=:username AND active=TRUE"
            ), {"username": username, "password_hash": password_hash})
            return bool(result.rowcount)

    async def check_rate_limit(self, key: str, limit: int, window_seconds: int = 60,
                               backoff_seconds: int = 30) -> int:
        """Atomically check shared throttle state; return retry delay or zero."""
        now = datetime.now(timezone.utc)
        async with self.sessions.begin() as session:
            await session.execute(insert(RateLimitState).values(bucket_key=key, attempts=[])
                                  .on_conflict_do_nothing(index_elements=[RateLimitState.bucket_key]))
            row = await session.get(RateLimitState, key, with_for_update=True)
            if row.blocked_until and row.blocked_until > now:
                return max(1, int((row.blocked_until - now).total_seconds()))
            attempts = [stamp for stamp in row.attempts
                        if datetime.fromisoformat(stamp) > now - timedelta(seconds=window_seconds)]
            if len(attempts) >= limit:
                row.attempts = attempts
                row.blocked_until = now + timedelta(seconds=backoff_seconds)
                return backoff_seconds
            attempts.append(now.isoformat())
            row.attempts = attempts
            row.blocked_until = None
            return 0
