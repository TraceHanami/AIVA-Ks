"""Unix-socket response executor service. Run as a separate, restricted OS user."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import socket
import stat
import struct
from datetime import datetime, timezone
import uuid

from chronos.config.settings import get_settings
from chronos.response.executor import (
    ResponseExecutionError, ResponseExecutor, UnsupportedResponseAction,
)
from chronos.response.policy_engine import ActionType, ResponseAction, ResponseMode
from chronos.storage.store import PostgresStore


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                  store: PostgresStore, executor: ResponseExecutor,
                  allowed_uid: int) -> None:
    try:
        peer = writer.get_extra_info("socket")
        if peer is None or not hasattr(socket, "SO_PEERCRED"):
            raise PermissionError("Unix peer credentials are unavailable")
        credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _peer_pid, peer_uid, _peer_gid = struct.unpack("3i", credentials)
        if peer_uid != allowed_uid:
            raise PermissionError("Unix socket peer UID is not authorized")
        raw = await asyncio.wait_for(reader.readline(), timeout=2)
        command = json.loads(raw)
        action_id, operation = command.get("action_id"), command.get("operation")
        if not isinstance(action_id, str) or operation not in {"execute", "rollback"}:
            raise ValueError("invalid executor command")
        action = (await store.claim_approved_action(action_id) if operation == "execute"
                  else await store.claim_action_rollback(action_id))
        if not action:
            raise ValueError("action is unapproved, expired, or has already been claimed")
        if operation == "execute":
            response = ResponseAction(
                response_id=action_id, action_type=ActionType(action["action_type"]),
                target=dict(action.get("target", {})), triggered_by="approved action",
                mode=ResponseMode.AUTO, status="awaiting_approval",
                policy_name=action.get("policy_name", ""),
            )
            try:
                result = executor.approve_and_execute(response, action["approved_by"])
                action["status"] = result.status
                action["execution_details"] = result.triggered_by
                audit_status = "SIMULATED" if result.status == "simulated" else "EXECUTED"
            except UnsupportedResponseAction as exc:
                action["status"] = "unsupported"
                action["supported"] = False
                action["execution_details"] = str(exc)
                audit_status = "UNSUPPORTED"
            except ResponseExecutionError as exc:
                action["status"] = "failed"
                action["execution_details"] = str(exc)
                audit_status = "FAILED"
        else:
            response = ResponseAction(
                response_id=action_id, action_type=ActionType(action["action_type"]),
                target=dict(action.get("target", {})), triggered_by="approved rollback",
                mode=ResponseMode.AUTO, status="executed", policy_name=action.get("policy_name", ""),
            )
            result = executor.rollback(response)
            action["status"] = "rolled_back" if result["success"] else "failed"
            action["rollback_details"] = result["details"]
            audit_status = "ROLLED_BACK" if result["success"] else "FAILED"
        await store.save_action(action_id, action.get("host_id", "live"), action)
        audit = {
            "id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": action.get("approved_by", "executor"), "action_id": action_id,
            "action_type": action["action_type"], "target": action.get("target", {}),
            "status": audit_status,
            "details": action.get("execution_details", action.get("rollback_details", "")),
        }
        await store.append_audit(audit)
        writer.write((json.dumps({"status": action["status"], "action": action}) + "\n").encode())
    except Exception as exc:
        writer.write((json.dumps({"error": type(exc).__name__}) + "\n").encode())
    finally:
        await writer.drain()
        writer.close()
        await writer.wait_closed()


async def serve() -> None:
    settings = get_settings()
    if not settings.DATABASE_URL:
        raise RuntimeError("AIVA_DATABASE_URL is required by the executor service")
    if settings.EXECUTOR_API_UID < 0:
        raise RuntimeError("AIVA_EXECUTOR_API_UID must be configured for SO_PEERCRED validation")
    socket_path = Path(settings.EXECUTOR_SOCKET_PATH)
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    parent_mode = stat.S_IMODE(socket_path.parent.stat().st_mode)
    if parent_mode & 0o007:
        raise RuntimeError("executor socket directory must not grant world permissions")
    try:
        socket_path.unlink()
    except FileNotFoundError:
        pass
    store = PostgresStore(settings.DATABASE_URL)
    executor = ResponseExecutor()
    old_umask = os.umask(0o117)
    try:
        server = await asyncio.start_unix_server(
            lambda r, w: _handle(r, w, store, executor, settings.EXECUTOR_API_UID),
            path=str(socket_path),
        )
    finally:
        os.umask(old_umask)
    os.chmod(socket_path, 0o660)
    try:
        async with server:
            await server.serve_forever()
    finally:
        await store.close()
        socket_path.unlink(missing_ok=True)


def main() -> None:
    asyncio.run(serve())


if __name__ == "__main__":
    main()
