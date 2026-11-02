"""Response action listing, approval, rejection, and tamper-evident audit API."""
from __future__ import annotations

from datetime import datetime, timezone
from datetime import timedelta
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from chronos.api.security import Principal, authenticated_principal, client_ip, request_limiter
from chronos.api.state import manager
from chronos.response.audit import append_audit_record, verify_audit_chain
from chronos.response.executor_client import submit_executor_command
from chronos.response.policy_engine import ActionType

router = APIRouter(tags=["Response Actions"])
class ActionDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LegacyActionApproveRequest(ActionDecisionRequest):
    action_id: str
    approved: bool = True


async def _audit(state, actor: str, action: dict, status: str, details: str, store=None) -> dict:
    entry = {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": actor,
        "action_id": action["action_id"],
        "action_type": action["action_type"],
        "target": dict(action.get("target", {})),
        "status": status,
        "details": details,
    }
    if store:
        persisted = await store.append_audit(entry)
        state.audit_log.append(persisted)
        return persisted
    return append_audit_record(state.audit_log, entry)


async def _lookup_action(host: str, action_id: str, request: Request):
    state = manager.get_state(host)
    for action in state.pending_actions:
        if action["action_id"] == action_id:
            return state, action
    store = getattr(request.app.state, "store", None)
    if store:
        for action in await store.load_actions(state.host_id):
            if action["action_id"] == action_id:
                state.pending_actions.append(action)
                return state, action
    raise HTTPException(status_code=404, detail={"code": "action_not_found", "message": "Action ID not found"})


async def _limit_approval(request: Request, principal: Principal) -> None:
    peer = client_ip(request)
    keys = (f"approval-account:{principal.username.casefold()}", f"approval-ip:{peer}")
    store = getattr(request.app.state, "store", None)
    for key in keys:
        if store:
            retry = await store.check_rate_limit(key, limit=10)
            if retry:
                raise HTTPException(status_code=429, detail="Too many requests",
                                    headers={"Retry-After": str(retry)})
        else:
            request_limiter.check(key, limit=10)


async def _approve(state, action: dict, principal: Principal, request: Request) -> dict:
    store = getattr(request.app.state, "store", None)
    await _limit_approval(request, principal)
    if action.get("status") == "unsupported" or action.get("supported") is False:
        await _audit(state, principal.username, action, "UNSUPPORTED", "Action is not executable by this build.", store)
        if store:
            await store.save_action(action["action_id"], state.host_id, action)
        return {"status": "unsupported", "action": action}
    if action["status"] != "pending_approval":
        raise HTTPException(
            status_code=409,
            detail={"code": "action_not_pending", "message": "Action is not awaiting approval"},
        )

    action["approved_by"] = principal.username
    action["approved_at"] = datetime.now(timezone.utc).isoformat()
    await _audit(state, principal.username, action, "APPROVED", "Authenticated analyst approved the action.", store)
    try:
        ActionType(action["action_type"])
    except ValueError:
        action["status"] = "unsupported"
        action["supported"] = False
        await _audit(state, principal.username, action, "UNSUPPORTED", "Unknown action type.", store)
        if store:
            await store.save_action(action["action_id"], state.host_id, action)
        return {"status": "unsupported", "action": action}

    action["status"] = "approved"
    action["approved_expires_at"] = (
        datetime.now(timezone.utc) + timedelta(minutes=5)
    ).isoformat()
    if store:
        await store.save_action(action["action_id"], state.host_id, action)
        try:
            result = await submit_executor_command(
                action["action_id"], socket_path=request.app.state.settings.EXECUTOR_SOCKET_PATH,
            )
            if "error" not in result:
                action.update(result.get("action", {}))
                state.pending_actions[:] = [
                    action if row.get("action_id") == action["action_id"] else row
                    for row in state.pending_actions
                ]
                return result
        except (OSError, TimeoutError, RuntimeError):
            pass
        return {"status": "approved", "action": action,
                "execution": "queued; separate executor is unavailable or has not replied"}
    return {"status": "approved", "action": action}


async def _reject(state, action: dict, principal: Principal, request: Request) -> dict:
    store = getattr(request.app.state, "store", None)
    await _limit_approval(request, principal)
    if action.get("status") == "unsupported" or action.get("supported") is False:
        await _audit(state, principal.username, action, "UNSUPPORTED", "Unsupported action cannot be approved or rejected.", store)
        return {"status": "unsupported", "action": action}
    if action["status"] != "pending_approval":
        raise HTTPException(
            status_code=409,
            detail={"code": "action_not_pending", "message": "Action is not awaiting approval"},
        )
    action["status"] = "rejected"
    action["rejected_by"] = principal.username
    action["rejected_at"] = datetime.now(timezone.utc).isoformat()
    entry = await _audit(state, principal.username, action, "REJECTED", "Authenticated analyst rejected the response action", store)
    return {"status": "updated", "action": action, "audit_entry": entry}


@router.get("/actions")
async def list_actions(
    request: Request,
    host: str = "live",
    status: Literal["pending", "pending_approval", "unsupported", "all"] = "all",
):
    state = manager.get_state(host)
    store = getattr(request.app.state, "store", None)
    actions = await store.load_actions(state.host_id) if store else state.pending_actions
    if status == "pending":
        actions = [action for action in actions if action["status"] in {"pending", "pending_approval"}]
    elif status != "all":
        actions = [action for action in actions if action["status"] == status]
    return {"actions": actions}


@router.get("/actions/audit")
async def list_action_audit(request: Request, host: str = "live"):
    state = manager.get_state(host)
    store = getattr(request.app.state, "store", None)
    audit_log = state.audit_log
    if store:
        audit_log = await store.audit_records()
    return {"audit_log": audit_log, "integrity_valid": verify_audit_chain(audit_log)}


async def _save_action(request: Request, state, action: dict) -> None:
    store = getattr(request.app.state, "store", None)
    if store:
        await store.save_action(action["action_id"], state.host_id, action)


@router.post("/actions/{action_id}/approve")
async def approve_pending_action(
    action_id: str,
    req: ActionDecisionRequest,
    request: Request,
    host: str = "live",
    principal: Principal = Depends(authenticated_principal),
):
    state, action = await _lookup_action(host, action_id, request)
    result = await _approve(state, action, principal, request)
    return result


@router.post("/actions/{action_id}/reject")
async def reject_pending_action(
    action_id: str,
    req: ActionDecisionRequest,
    request: Request,
    host: str = "live",
    principal: Principal = Depends(authenticated_principal),
):
    state, action = await _lookup_action(host, action_id, request)
    result = await _reject(state, action, principal, request)
    await _save_action(request, state, action)
    return result


@router.post("/actions/{action_id}/rollback")
async def rollback_action(
    action_id: str,
    request: Request,
    host: str = "live",
    principal: Principal = Depends(authenticated_principal),
):
    state, action = await _lookup_action(host, action_id, request)
    await _limit_approval(request, principal)
    if action.get("status") != "executed":
        raise HTTPException(status_code=409, detail="Only executed actions can be rolled back")
    store = getattr(request.app.state, "store", None)
    if not store:
        raise HTTPException(status_code=503, detail="Persistent executor state is required")
    try:
        result = await submit_executor_command(
            action_id, operation="rollback", socket_path=request.app.state.settings.EXECUTOR_SOCKET_PATH,
        )
    except (OSError, TimeoutError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail="Response executor unavailable") from exc
    if "error" in result:
        raise HTTPException(status_code=409, detail="Executor rejected rollback")
    action.update(result.get("action", {}))
    action["rollback_details"] = action.get("rollback_details", "")
    await _save_action(request, state, action)
    return {"status": action["status"], "action": action, "rollback": result}


@router.post("/actions/approve")
async def legacy_approve_action(
    req: LegacyActionApproveRequest,
    request: Request,
    host: str = "live",
    principal: Principal = Depends(authenticated_principal),
):
    """Compatibility route; identity always comes from its verified bearer token."""
    state, action = await _lookup_action(host, req.action_id, request)
    if req.approved:
        result = await _approve(state, action, principal, request)
        if result["status"] == "unsupported":
            await _save_action(request, state, action)
    else:
        result = await _reject(state, action, principal, request)
        await _save_action(request, state, action)
    return result
