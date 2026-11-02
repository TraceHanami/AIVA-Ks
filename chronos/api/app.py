"""
CHRONOS API Application Factory.

Creates the FastAPI application instance with CORS middleware, background sensors lifespan,
and domain router mounts.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from chronos.config.settings import Settings, get_settings
from chronos.sensors.collector import live_collector_worker
from chronos.sensors.kafka_consumer import kafka_collector_worker
from chronos.api.state import manager, case_service, threat_intel, ueba, replay_service
from chronos.storage.store import PostgresStore
from chronos.api.security import token_revoked_locally
from chronos.api.tickets import ticket_registry
from chronos.api.security import (
    ROLE_ORDER,
    decode_access_token,
    validate_security_config,
)
from chronos.response.process_identity import capture_process_identity

# Import domain routers
from chronos.api.routers import dashboard, cases, threat_intel as ti_router, ueba as ueba_router, actions, copilot, replay, scanner
from chronos.api.routers import auth as auth_router

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = app.state.settings
    validate_security_config(require_users=not bool(settings.DATABASE_URL), settings=settings)
    try:
        identity_path = Path(settings.API_IDENTITY_FILE)
        identity_path.parent.mkdir(parents=True, exist_ok=True)
        identity = capture_process_identity(os.getpid())
        if identity:
            identity_path.write_text(json.dumps(identity), encoding="utf-8")
            os.chmod(identity_path, 0o640)
    except OSError:
        logger.info("executor identity file unavailable; API process identity is not shared")
    store = PostgresStore(settings.DATABASE_URL) if settings.DATABASE_URL else None
    app.state.store = store
    if store:
        async with store.engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
        snapshots = await store.latest_snapshots()
        for state in (manager.live_state, manager.test_state):
            snapshot = snapshots.get(state.host_id)
            if snapshot:
                state.restore_snapshot(snapshot["graph"], snapshot["state"])
        manager.live_state.audit_log = await store.audit_records()
        for state in (manager.live_state, manager.test_state):
            state.pending_actions = await store.load_actions(state.host_id)
        await store.close_expired_auth_state()
        cases = await store.load_cases()
        if cases:
            case_service.restore_cases(cases)
    if not settings.COLLECTOR_ENABLED:
        logger.info("live collector disabled by configuration")
        task = None
    else:
        mode = settings.COLLECTOR_MODE
        if mode not in {"psutil", "kafka"}:
            raise ValueError("COLLECTOR_MODE must be either 'psutil' or 'kafka'")
        logger.info("live collector mode active: %s", mode)
        if mode == "kafka":
            logger.warning(
                "Kafka collector captures IPv4 connect attempts only; IPv6 and successful/accepted session telemetry are absent"
            )
            task = asyncio.create_task(kafka_collector_worker(
                manager.pipeline_metrics, store, settings=settings,
            ))
        else:
            task = asyncio.create_task(live_collector_worker(manager, manager.pipeline_metrics, store))
    try:
        yield
    finally:
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        if store:
            await store.close()


def create_app(config: Settings | None = None) -> FastAPI:
    config = config or get_settings()
    app = FastAPI(
        title=config.PROJECT_NAME,
        description="Cyber Threat Understanding & Response Operating System API",
        version=config.VERSION,
        lifespan=lifespan,
    )
    app.state.settings = config

    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.CORS_ORIGINS,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def authenticate_rest(request: Request, call_next):
        if request.url.path in {"/api/auth/login", "/livez"} or request.method == "OPTIONS":
            return await call_next(request)
        authorization = request.headers.get("authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return JSONResponse({"detail": "Bearer authentication required"}, status_code=401)
        try:
            principal = decode_access_token(token)
        except Exception as exc:
            status_code = getattr(exc, "status_code", 401)
            return JSONResponse({"detail": getattr(exc, "detail", "Invalid token")}, status_code=status_code)
        if token_revoked_locally(principal.jti):
            return JSONResponse({"detail": "Token has been revoked"}, status_code=401)
        store = getattr(request.app.state, "store", None)
        if store and await store.token_revoked(principal.jti):
            return JSONResponse({"detail": "Token has been revoked"}, status_code=401)
        minimum_role = "admin" if request.url.path == "/api/reset" else (
            "read_only" if request.url.path == "/api/auth/ws-ticket" else "analyst"
        )
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            if ROLE_ORDER.get(principal.role, -1) < ROLE_ORDER[minimum_role]:
                return JSONResponse({"detail": "Insufficient role"}, status_code=403)
        request.state.principal = principal
        return await call_next(request)

    # Mount domain routers
    app.include_router(auth_router.router, prefix="/api")
    app.include_router(dashboard.router, prefix="/api")
    app.include_router(cases.router, prefix="/api")
    app.include_router(ti_router.router, prefix="/api")
    app.include_router(ueba_router.router, prefix="/api")
    app.include_router(actions.router, prefix="/api")
    app.include_router(copilot.router, prefix="/api")
    app.include_router(replay.router, prefix="/api")
    app.include_router(scanner.router, prefix="/api")

    @app.websocket("/api/graphs/live/{host_id}")
    async def live_graph_ticket(websocket: WebSocket, host_id: str):
        origin = websocket.headers.get("origin", "")
        if origin not in config.CORS_ORIGINS:
            await websocket.close(code=4403)
            return
        ticket_value = websocket.query_params.get("ticket", "")
        store = getattr(websocket.app.state, "store", None)
        ticket = (
            await store.consume_ws_ticket(ticket_value, origin)
            if store else ticket_registry.consume(ticket_value, origin)
        )
        if ticket is None:
            await websocket.close(code=4401)
            return
        await websocket.accept()
        try:
            await websocket.send_json({"type": "connected", "host_id": host_id,
                                       "username": ticket["username"] if isinstance(ticket, dict) else ticket.username})
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass

    @app.get("/livez", include_in_schema=False)
    async def liveness():
        return {"status": "ok"}

    return app


app = create_app()
