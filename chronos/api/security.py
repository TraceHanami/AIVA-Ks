"""JWT authentication, role checks, and bounded in-memory request throttles."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
import json
import ipaddress
import logging
import os
import secrets
import threading
import time
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import HTTPException, Request, status

from chronos.config.settings import get_settings

logger = logging.getLogger(__name__)
ROLE_ORDER = {"read_only": 0, "analyst": 1, "admin": 2}
TOKEN_ISSUER = "aiva-ks"
TOKEN_TTL_SECONDS = 15 * 60
_DEV_SECRET = secrets.token_urlsafe(48)
_password_hasher = PasswordHasher()


@dataclass(frozen=True)
class Principal:
    username: str
    role: str
    jti: str = ""
    expires_at: int = 0


def signing_secret(settings=None) -> str:
    settings = settings or get_settings()
    secret = os.getenv("AIVA_JWT_SECRET", "")
    if not secret:
        if settings.ENVIRONMENT.lower() in {"development", "dev", "test"}:
            return _DEV_SECRET
        raise RuntimeError("AIVA_JWT_SECRET must be configured outside development")
    if len(secret.encode("utf-8")) < 32:
        raise RuntimeError("AIVA_JWT_SECRET must contain at least 32 bytes")
    return secret


def _jwt_keyring() -> tuple[str, dict[str, str]]:
    current_kid = os.getenv("AIVA_JWT_KEY_ID", "current")
    current = signing_secret()
    keys = {current_kid: current}
    old_kid, old_secret = os.getenv("AIVA_JWT_OLD_KEY_ID", ""), os.getenv("AIVA_JWT_OLD_SECRET", "")
    if bool(old_kid) != bool(old_secret):
        raise RuntimeError("AIVA_JWT_OLD_KEY_ID and AIVA_JWT_OLD_SECRET must be configured together")
    if old_secret:
        if len(old_secret.encode("utf-8")) < 32:
            raise RuntimeError("AIVA_JWT_OLD_SECRET must contain at least 32 bytes")
        if old_kid == current_kid:
            raise RuntimeError("Current and old JWT key IDs must differ")
        keys[old_kid] = old_secret
    return current_kid, keys


def configured_users() -> dict[str, dict[str, str]]:
    raw = os.getenv("AIVA_AUTH_USERS_JSON", "[]")
    try:
        values = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("AIVA_AUTH_USERS_JSON must be valid JSON") from exc
    if not isinstance(values, list):
        raise RuntimeError("AIVA_AUTH_USERS_JSON must be a JSON list")
    users: dict[str, dict[str, str]] = {}
    for value in values:
        if not isinstance(value, dict):
            raise RuntimeError("Each configured auth user must be an object")
        username = value.get("username")
        password_hash = value.get("password_hash")
        role = value.get("role")
        if not isinstance(username, str) or not username or not isinstance(password_hash, str):
            raise RuntimeError("Configured users require username and Argon2 password_hash")
        if role not in ROLE_ORDER:
            raise RuntimeError("Configured user role must be read_only, analyst, or admin")
        users[username] = {"password_hash": password_hash, "role": role}
    return users


def validate_security_config(require_users: bool = True, settings=None) -> None:
    settings = settings or get_settings()
    signing_secret(settings)
    _jwt_keyring()
    for key_name, key_value in (
        ("AIVA_KAFKA_EVENT_HMAC_SECRET", settings.KAFKA_EVENT_HMAC_SECRET),
        ("AIVA_KAFKA_EVENT_HMAC_OLD_SECRET", settings.KAFKA_EVENT_HMAC_OLD_SECRET),
    ):
        if key_value and len(key_value.encode("utf-8")) < 32:
            raise RuntimeError(f"{key_name} must contain at least 32 bytes")
    if "*" in settings.CORS_ORIGINS:
        raise RuntimeError("AIVA_CORS_ORIGINS must list explicit origins; wildcard CORS is not allowed")
    users = configured_users()
    if require_users and settings.ENVIRONMENT.lower() not in {"development", "dev", "test"} and not users:
        raise RuntimeError("AIVA_AUTH_USERS_JSON must define at least one user outside development")
    if settings.ENVIRONMENT.lower() in {"development", "dev", "test"} and not os.getenv("AIVA_JWT_SECRET"):
        logger.warning("AIVA_JWT_SECRET missing in development; using an ephemeral process-local key")


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        return _password_hasher.verify(encoded_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def issue_access_token(username: str, role: str) -> str:
    if role not in ROLE_ORDER:
        raise ValueError("unsupported role")
    now = int(time.time())
    current_kid, keys = _jwt_keyring()
    return jwt.encode(
        {
            "sub": username,
            "role": role,
            "iss": TOKEN_ISSUER,
            "iat": now,
            "exp": now + TOKEN_TTL_SECONDS,
            "jti": secrets.token_urlsafe(16),
        },
        keys[current_kid],
        algorithm="HS256",
        headers={"kid": current_kid},
    )


def decode_access_token(token: str) -> Principal:
    try:
        _current_kid, keys = _jwt_keyring()
        header = jwt.get_unverified_header(token)
        kid = header.get("kid", "current")
        secret = keys.get(kid)
        if not secret:
            raise jwt.InvalidTokenError("unknown signing key")
        payload = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            issuer=TOKEN_ISSUER,
            options={"require": ["sub", "role", "exp", "iat", "iss", "jti"]},
        )
        role = payload["role"]
        if role == "viewer":
            role = "read_only"  # Normalize tokens issued by the legacy backend login.
        if role not in ROLE_ORDER or not isinstance(payload["sub"], str):
            raise jwt.InvalidTokenError("invalid principal claims")
        return Principal(
            username=payload["sub"], role=role, jti=payload["jti"],
            expires_at=int(payload["exp"]),
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired bearer token") from exc


class SlidingWindowLimiter:
    """Small bounded limiter for login and approval endpoints in one API process."""

    def __init__(self, max_keys: int = 10_000):
        self.max_keys = max_keys
        self._attempts: dict[str, deque[float]] = defaultdict(deque)
        self._blocked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_seconds: int = 60,
              backoff_seconds: int = 30) -> None:
        now = time.monotonic()
        with self._lock:
            attempts = self._attempts[key]
            blocked_until = self._blocked_until.get(key, 0)
            if blocked_until > now:
                raise HTTPException(status_code=429, detail="Too many requests",
                                    headers={"Retry-After": str(max(1, int(blocked_until - now)))})
            self._blocked_until.pop(key, None)
            while attempts and now - attempts[0] >= window_seconds:
                attempts.popleft()
            if len(attempts) >= limit:
                self._blocked_until[key] = now + backoff_seconds
                raise HTTPException(status_code=429, detail="Too many requests",
                                    headers={"Retry-After": str(backoff_seconds)})
            attempts.append(now)
            if len(self._attempts) > self.max_keys:
                oldest_key = min(self._attempts, key=lambda item: self._attempts[item][-1] if self._attempts[item] else 0)
                self._attempts.pop(oldest_key, None)
                self._blocked_until.pop(oldest_key, None)


request_limiter = SlidingWindowLimiter()


_revoked_tokens: dict[str, int] = {}
_revoked_lock = threading.Lock()


def revoke_token_locally(jti: str, expires_at: int) -> None:
    with _revoked_lock:
        _revoked_tokens[jti] = expires_at
        now = int(time.time())
        for key, expiry in list(_revoked_tokens.items()):
            if expiry <= now:
                _revoked_tokens.pop(key, None)


def token_revoked_locally(jti: str) -> bool:
    with _revoked_lock:
        expiry = _revoked_tokens.get(jti)
        if expiry is None:
            return False
        if expiry <= int(time.time()):
            _revoked_tokens.pop(jti, None)
            return False
        return True


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    trusted = getattr(getattr(request.app, "state", None), "settings", get_settings()).TRUSTED_PROXY_CIDRS
    try:
        peer_ip = ipaddress.ip_address(peer)
        networks = [ipaddress.ip_network(value.strip(), strict=False) for value in trusted if value.strip()]
    except ValueError:
        return peer
    if not any(peer_ip in network for network in networks):
        return peer
    forwarded = request.headers.get("x-forwarded-for", "")
    chain = [item.strip() for item in forwarded.split(",") if item.strip()]
    for candidate in reversed(chain):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            return peer
        if not any(address in network for network in networks):
            return str(address)
    return str(peer_ip)


def require_minimum_role(principal: Principal, minimum: str) -> None:
    if ROLE_ORDER.get(principal.role, -1) < ROLE_ORDER[minimum]:
        raise HTTPException(status_code=403, detail="Insufficient role")


async def authenticated_principal(request: Request) -> Principal:
    principal = getattr(request.state, "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="Bearer authentication required")
    return principal
