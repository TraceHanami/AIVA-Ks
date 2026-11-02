"""Bearer-token login for the in-memory Chronos API deployment."""
from __future__ import annotations

import secrets
from datetime import datetime, timezone

from argon2 import PasswordHasher
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from fastapi.responses import JSONResponse

from chronos.api.security import (
    configured_users,
    client_ip,
    Principal,
    issue_access_token,
    request_limiter,
    revoke_token_locally,
    verify_password,
)
from chronos.api.tickets import ticket_registry
from chronos.config.settings import get_settings

router = APIRouter(tags=["Authentication"])
hasher = PasswordHasher()
DUMMY_HASH = hasher.hash(secrets.token_urlsafe(32))


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


class CreateUserRequest(LoginRequest):
    role: str


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=12, max_length=1024)


async def _rate_limit(request: Request, *keys: str, limit: int = 5) -> None:
    store = getattr(request.app.state, "store", None)
    for key in keys:
        if store:
            retry = await store.check_rate_limit(key, limit=limit)
            if retry:
                raise HTTPException(status_code=429, detail="Too many requests",
                                    headers={"Retry-After": str(retry)})
        else:
            request_limiter.check(key, limit=limit)


@router.post("/auth/login")
async def login(request: Request, body: LoginRequest):
    peer = client_ip(request)
    await _rate_limit(request, f"login-ip:{peer}",
                      f"login-account:{body.username.casefold()}")
    store = getattr(request.app.state, "store", None)
    configured = await store.authenticate_user(body.username) if store else configured_users().get(body.username)
    password_hash = configured["password_hash"] if configured else DUMMY_HASH
    password_ok = verify_password(body.password, password_hash)
    if not configured or not configured.get("active", True) or not password_ok:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    role = "read_only" if configured["role"] == "viewer" else configured["role"]
    token = issue_access_token(body.username, role)
    response = {
        "access_token": token,
        "token_type": "bearer",
        "role": role,
    }
    result = JSONResponse(response)
    result.headers["Cache-Control"] = "no-store"
    result.headers["Pragma"] = "no-cache"
    return result


@router.post("/auth/logout", status_code=204)
async def logout(request: Request):
    principal: Principal = request.state.principal
    store = getattr(request.app.state, "store", None)
    if store:
        await store.revoke_token(principal.jti, datetime.fromtimestamp(principal.expires_at, timezone.utc))
    else:
        revoke_token_locally(principal.jti, principal.expires_at)
    return JSONResponse(None, status_code=204, headers={"Cache-Control": "no-store"})


@router.post("/auth/ws-ticket")
async def issue_ws_ticket(request: Request):
    principal: Principal = request.state.principal
    origin = request.headers.get("origin", "")
    if origin not in request.app.state.settings.CORS_ORIGINS:
        raise HTTPException(status_code=403, detail="Origin is not allowed")
    store = getattr(request.app.state, "store", None)
    ticket = (
        await store.issue_ws_ticket(principal.username, principal.role, origin)
        if store else ticket_registry.issue(principal.username, principal.role, origin)
    )
    return JSONResponse({"ticket": ticket, "expires_in": 20}, headers={"Cache-Control": "no-store"})


@router.get("/auth/users")
async def list_users(request: Request):
    principal: Principal = request.state.principal
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    store = getattr(request.app.state, "store", None)
    if not store:
        raise HTTPException(status_code=503, detail="Persistent user management requires PostgreSQL")
    return {"users": await store.list_users()}


@router.post("/auth/users", status_code=201)
async def create_user(request: Request, body: CreateUserRequest):
    principal: Principal = request.state.principal
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    if body.role not in {"read_only", "analyst", "admin"}:
        raise HTTPException(status_code=422, detail="Unsupported role")
    store = getattr(request.app.state, "store", None)
    if not store:
        raise HTTPException(status_code=503, detail="Persistent user management requires PostgreSQL")
    try:
        await store.create_user(body.username, hasher.hash(body.password), body.role)
    except Exception as exc:
        raise HTTPException(status_code=409, detail="Username is unavailable") from exc
    return {"username": body.username, "role": body.role, "active": True}


@router.post("/auth/users/{username}/disable")
async def disable_user(username: str, request: Request):
    principal: Principal = request.state.principal
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    if username == principal.username:
        raise HTTPException(status_code=409, detail="An administrator cannot disable their own account")
    store = getattr(request.app.state, "store", None)
    if not store:
        raise HTTPException(status_code=503, detail="Persistent user management requires PostgreSQL")
    if not await store.disable_user(username):
        raise HTTPException(status_code=404, detail="Active user not found")
    return {"username": username, "active": False}


@router.post("/auth/password")
async def change_password(request: Request, body: PasswordChangeRequest):
    principal: Principal = request.state.principal
    store = getattr(request.app.state, "store", None)
    if not store:
        raise HTTPException(status_code=503, detail="Persistent password changes require PostgreSQL")
    user = await store.authenticate_user(principal.username)
    if not user or not verify_password(body.current_password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid current password")
    await store.change_password(principal.username, hasher.hash(body.new_password))
    await store.revoke_token(principal.jti, datetime.fromtimestamp(principal.expires_at, timezone.utc))
    return JSONResponse({"status": "password_changed"}, headers={"Cache-Control": "no-store"})
