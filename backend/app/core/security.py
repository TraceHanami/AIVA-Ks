"""Compatibility dependencies backed by the shared Chronos JWT verifier."""
from __future__ import annotations

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from chronos.api.security import ROLE_ORDER, Principal, decode_access_token

ROLE_RANK = ROLE_ORDER
security_scheme = HTTPBearer(auto_error=False)


def decode_token(token: str) -> Principal:
    return decode_access_token(token)


def require_role(min_role: str):
    minimum = "read_only" if min_role == "viewer" else min_role

    async def dependency(
        creds: HTTPAuthorizationCredentials | None = Depends(security_scheme),
    ) -> Principal:
        if creds is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Bearer authentication required")
        principal = decode_token(creds.credentials)
        if ROLE_RANK.get(principal.role, -1) < ROLE_RANK[minimum]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
        return principal

    return dependency
