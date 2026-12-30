"""Bearer-token and OIDC authentication with MFA claim enforcement."""
from __future__ import annotations

import hmac
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient

from .config import Settings, get_settings

bearer = HTTPBearer(auto_error=False)
bearer_dependency = Depends(bearer)


@dataclass(frozen=True)
class Principal:
    role: str
    subject: str = "local-operator"


@lru_cache(maxsize=8)
def _jwk_client(url: str) -> PyJWKClient:
    return PyJWKClient(url, cache_keys=True, lifespan=300, timeout=5)


def principal_from_oidc_claims(claims: dict, settings: Settings) -> Principal:
    subject = claims.get("sub")
    roles = claims.get(settings.oidc_role_claim, [])
    if isinstance(roles, str):
        roles = [roles]
    if not isinstance(subject, str) or not subject or not isinstance(roles, list):
        raise ValueError("OIDC token is missing subject or role claims.")
    allowed = {"admin", "soc_manager", "analyst", "responder", "auditor", "viewer"}
    matched = [role for role in roles if isinstance(role, str) and role in allowed]
    if not matched:
        raise ValueError("OIDC token has no recognized CyberAgent-X role.")
    if settings.oidc_require_mfa:
        amr = claims.get("amr", [])
        if isinstance(amr, str):
            amr = [amr]
        if not isinstance(amr, list) or not set(amr).intersection({"mfa", "otp", "hwk", "sms", "webauthn"}):
            raise ValueError("OIDC token does not prove an MFA-authenticated session.")
    priority = ["admin", "soc_manager", "responder", "analyst", "auditor", "viewer"]
    role = next(item for item in priority if item in matched)
    return Principal(role=role, subject=subject)


def verify_oidc_token(token: str, settings: Settings) -> Principal:
    if len(token) > 16384:
        raise ValueError("OIDC token exceeds the maximum size.")
    signing_key = _jwk_client(settings.oidc_jwks_url).get_signing_key_from_jwt(token).key
    claims = jwt.decode(
        token,
        signing_key,
        algorithms=["RS256", "ES256", "PS256"],
        audience=settings.oidc_audience,
        issuer=settings.oidc_issuer,
        options={"require": ["exp", "iat", "sub", "iss", "aud"]},
        leeway=30,
    )
    return principal_from_oidc_claims(claims, settings)


def require_roles(*allowed_roles: str) -> Callable:
    """Return a dependency that authenticates a token and checks fine-grained roles."""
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
        if settings.oidc_enabled:
            try:
                principal = verify_oidc_token(credentials.credentials, settings)
            except (jwt.PyJWTError, ValueError, OSError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="OIDC authentication failed.",
                    headers={"WWW-Authenticate": "Bearer"},
                ) from exc
        else:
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
            principal = Principal(role=matched_role, subject=f"static:{matched_role}")
        if principal.role not in allowed_roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role.")
        return principal

    return dependency


read_access = require_roles("admin", "soc_manager", "analyst", "responder", "auditor", "viewer")
write_access = require_roles("admin", "soc_manager", "analyst", "responder")
admin_access = require_roles("admin")
audit_access = require_roles("admin", "auditor")
