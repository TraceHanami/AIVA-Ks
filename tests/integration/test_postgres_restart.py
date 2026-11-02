"""PostgreSQL restart coverage; requires migrated disposable test database."""
from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from chronos.api.state import SecurityState
from chronos.storage.store import PostgresStore
from sqlalchemy import text


DATABASE_URL = os.environ.get("AIVA_TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="set AIVA_TEST_DATABASE_URL to a migrated disposable PostgreSQL database"
)


def test_events_actions_and_audit_survive_store_restart():
    async def scenario():
        host_id = f"restart-test-{uuid.uuid4()}"
        event_id = f"restart-event-{uuid.uuid4()}"
        action_id = f"restart-action-{uuid.uuid4()}"
        store = PostgresStore(DATABASE_URL)
        state = SecurityState(host_id=host_id)
        state.events = []
        state.graph = state.graph.__class__(host_id)
        state._seen_event_ids.clear()
        state.pending_actions = [{
            "action_id": action_id, "action_type": "quarantine_file",
            "target": {"path": "/tmp/test"}, "status": "pending_approval",
            "supported": True,
        }]
        event = {
            "event_id": event_id, "time": "2026-10-22T10:00:00+00:00",
            "host_id": host_id, "pid": 77, "comm": "restart-test",
            "syscall": "execve", "category": "process", "args": {"filename": "/bin/true"},
        }
        assert state.add_event(event)
        assert await store.persist_event_snapshot(event, state)
        await store.save_action(action_id, host_id, state.pending_actions[0])
        await store.append_audit({
            "id": f"{uuid.uuid4()}", "timestamp": "2026-10-22T10:00:00+00:00",
            "actor": "restart-test", "action_id": action_id,
            "action_type": "quarantine_file", "target": {},
            "status": "APPROVED", "details": "restart test record",
        })
        await store.close()

        restarted = PostgresStore(DATABASE_URL)
        try:
            assert await restarted.has_event(event_id)
            assert not await restarted.persist_event_snapshot(event, state)
            snapshot = await restarted.latest_snapshot(host_id)
            assert snapshot and snapshot["state"]["events"]
            assert any(row["action_id"] == action_id and row["status"] == "pending_approval"
                       for row in await restarted.load_actions(host_id))
            assert await restarted.audit_integrity()
            async with restarted.sessions() as session:
                count = (await session.execute(text(
                    "SELECT count(*) FROM telemetry_events WHERE event_id=:id"
                ), {"id": event_id})).scalar_one()
                assert count == 1
        finally:
            # These rows are unique to the test and only non-append-only tables
            # are cleaned; the append-only chain retains the test audit record.
            async with restarted.sessions.begin() as session:
                from sqlalchemy import text
                await session.execute(text("DELETE FROM response_action_records WHERE action_id=:id"), {"id": action_id})
                await session.execute(text("DELETE FROM graph_snapshots WHERE host_id=:host"), {"host": host_id})
                await session.execute(text("DELETE FROM telemetry_events WHERE event_id=:id"), {"id": event_id})
                await session.execute(text("DELETE FROM telemetry_event_ids WHERE event_id=:id"), {"id": event_id})
            await restarted.close()

    asyncio.run(scenario())


def test_duplicate_event_id_has_one_hypertable_row():
    async def scenario():
        event_id = f"duplicate-event-{uuid.uuid4()}"
        now = datetime.now(timezone.utc)
        event = {
            "event_id": event_id, "time": now.isoformat(), "host_id": "duplicate-test",
            "pid": 1, "syscall": "execve", "category": "process", "args": {},
        }
        store = PostgresStore(DATABASE_URL)
        try:
            assert await store.persist_event(event) is True
            assert await store.persist_event(event) is False
            async with store.sessions() as session:
                count = (await session.execute(text(
                    "SELECT count(*) FROM telemetry_events WHERE event_id=:id"
                ), {"id": event_id})).scalar_one()
            assert count == 1
        finally:
            async with store.sessions.begin() as session:
                await session.execute(text("DELETE FROM telemetry_events WHERE event_id=:id"), {"id": event_id})
                await session.execute(text("DELETE FROM telemetry_event_ids WHERE event_id=:id"), {"id": event_id})
            await store.close()
    asyncio.run(scenario())


def test_audit_concurrent_writers_and_runtime_role_are_serialized():
    async def scenario():
        store = PostgresStore(DATABASE_URL)
        records = [{
            "id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": "concurrency-test", "action_id": str(uuid.uuid4()),
            "action_type": "alert_only", "target": {}, "status": "APPROVED",
            "details": "concurrent writer test",
        } for _ in range(16)]
        try:
            await asyncio.gather(*(store.append_audit(record) for record in records))
            assert await store.audit_integrity()
            async with store.sessions() as session:
                can_update = (await session.execute(text(
                    "SELECT has_table_privilege(current_user, 'audit_entries', 'UPDATE')"
                ))).scalar_one()
                is_owner = (await session.execute(text(
                    "SELECT pg_get_userbyid(c.relowner)=current_user "
                    "FROM pg_class c WHERE c.relname='audit_entries'"
                ))).scalar_one()
            assert can_update is False
            assert is_owner is False
        finally:
            await store.close()
    asyncio.run(scenario())


def test_websocket_ticket_concurrent_consume_is_single_use():
    async def scenario():
        store = PostgresStore(DATABASE_URL)
        try:
            ticket = await store.issue_ws_ticket("race", "analyst", "https://soc.example")
            results = await asyncio.gather(
                store.consume_ws_ticket(ticket, "https://soc.example"),
                store.consume_ws_ticket(ticket, "https://soc.example"),
            )
            assert sum(result is not None for result in results) == 1
        finally:
            await store.close()
    asyncio.run(scenario())


def test_executor_claim_rejects_unapproved_expired_and_replayed_actions():
    async def scenario():
        store = PostgresStore(DATABASE_URL)
        host = "executor-claim-test"
        pending_id, expired_id, ready_id = [str(uuid.uuid4()) for _ in range(3)]
        try:
            for action_id, status, expiry in (
                (pending_id, "pending_approval", (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()),
                (expired_id, "approved", (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()),
                (ready_id, "approved", (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()),
            ):
                await store.save_action(action_id, host, {
                    "action_id": action_id, "action_type": "alert_only", "target": {},
                    "status": status, "approved_by": "integration-test",
                    "approved_expires_at": expiry,
                })
            assert await store.claim_approved_action(pending_id) is None
            assert await store.claim_approved_action(expired_id) is None
            claimed = await store.claim_approved_action(ready_id)
            assert claimed and claimed["status"] == "executing"
            assert await store.claim_approved_action(ready_id) is None
        finally:
            async with store.sessions.begin() as session:
                for action_id in (pending_id, expired_id, ready_id):
                    await session.execute(text("DELETE FROM response_action_records WHERE action_id=:id"), {"id": action_id})
            await store.close()
    asyncio.run(scenario())
