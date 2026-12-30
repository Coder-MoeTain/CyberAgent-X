"""Bearer-token authentication and role checks for the API."""
from __future__ import annotations

import hmac
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import get_settings

bearer = HTTPBearer(auto_error=False)
bearer_dependency = Depends(bearer)


@dataclass(frozen=True)
class Principal:
    role: str


def require_roles(*allowed_roles: str) -> Callable:
    """Return a dependency that authenticates a bearer token and checks its role."""
    def dependency(
        credentials: HTTPAuthorizationCredentials | None = bearer_dependency,
    ) -> Principal | None:
        settings = get_settings()
        if not settings.auth_enabled:
            return None
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bearer authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        matched_role = None
        for role, expected in settings.api_tokens.items():
            if hmac.compare_digest(credentials.credentials, expected):
                matched_role = role
        if matched_role is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid bearer token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if matched_role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role.",
            )
        return Principal(role=matched_role)

    return dependency


read_access = require_roles("admin", "analyst", "viewer")
write_access = require_roles("admin", "analyst")
admin_access = require_roles("admin")
