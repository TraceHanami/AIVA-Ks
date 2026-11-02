from datetime import datetime, timezone

from argon2 import PasswordHasher
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from chronos.api.security import issue_access_token, request_limiter, verify_password
from chronos.api.security import Principal
from chronos.api.tickets import ticket_registry
from chronos.config.settings import get_settings
from app.db.session import get_session
from app.models.orm import User

router = APIRouter()
dummy_hash = PasswordHasher().hash("nonexistent-user-dummy-password")


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str


@router.post("/login", response_model=LoginResponse)
async def login(body: LoginRequest, request: Request, session: AsyncSession = Depends(get_session)):
    peer = request.client.host if request.client else "unknown"
    request_limiter.check(f"login:{peer}", limit=5)
    result = await session.execute(
        select(User).where(User.username == body.username, User.active.is_(True))
    )
    user = result.scalar_one_or_none()

    # verify_password still runs (against a dummy hash) even when the user
    # doesn't exist, so login timing doesn't leak which usernames are valid
    password_ok = verify_password(body.password, user.password_hash if user else dummy_hash)

    if not user or not password_ok:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    await session.execute(
        update(User).where(User.user_id == user.user_id).values(last_login_at=datetime.now(timezone.utc))
    )
    await session.commit()

    role = "read_only" if user.role == "viewer" else user.role
    try:
        token = issue_access_token(user.username, role)
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="Account role is not allowed") from exc
    response = JSONResponse(LoginResponse(access_token=token, role=role).model_dump())
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


@router.post("/ws-ticket")
async def issue_ws_ticket(request: Request):
    principal: Principal = request.state.principal
    origin = request.headers.get("origin", "")
    if origin not in request.app.state.settings.CORS_ORIGINS:
        raise HTTPException(status_code=403, detail="Origin is not allowed")
    store = getattr(request.app.state, "store", None)
    ticket = await store.issue_ws_ticket(principal.username, principal.role, origin) if store else (
        ticket_registry.issue(principal.username, principal.role, origin)
    )
    return JSONResponse({"ticket": ticket, "expires_in": 20}, headers={"Cache-Control": "no-store"})
