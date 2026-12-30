import pytest

from cyberagent_x.auth import principal_from_oidc_claims
from cyberagent_x.config import Settings


def _settings():
    return Settings(
        environment="production",
        auth_enabled=True,
        oidc_enabled=True,
        oidc_issuer="https://id.example.org/",
        oidc_audience="cyberagent-x",
        oidc_jwks_url="https://id.example.org/.well-known/jwks.json",
        oidc_role_claim="roles",
        oidc_require_mfa=True,
    )


def test_oidc_claims_require_mfa_and_map_fine_grained_roles():
    principal = principal_from_oidc_claims({
        "sub": "user-123",
        "roles": ["viewer", "analyst"],
        "amr": ["pwd", "otp"],
    }, _settings())
    assert principal.subject == "user-123"
    assert principal.role == "analyst"


def test_oidc_claims_reject_missing_mfa_and_unknown_roles():
    with pytest.raises(ValueError, match="MFA"):
        principal_from_oidc_claims({
            "sub": "user-123", "roles": ["analyst"], "amr": ["pwd"]
        }, _settings())
    with pytest.raises(ValueError, match="recognized"):
        principal_from_oidc_claims({
            "sub": "user-123", "roles": ["guest"], "amr": ["mfa"]
        }, _settings())


def test_production_oidc_requires_https_jwks_and_mfa():
    with pytest.raises(ValueError, match="HTTPS"):
        Settings(
            environment="production", auth_enabled=True, oidc_enabled=True,
            oidc_issuer="https://id.example.org/", oidc_audience="cyberagent-x",
            oidc_jwks_url="http://id.example.org/jwks", oidc_require_mfa=True,
        )
    with pytest.raises(ValueError, match="MFA"):
        Settings(
            environment="production", auth_enabled=True, oidc_enabled=True,
            oidc_issuer="https://id.example.org/", oidc_audience="cyberagent-x",
            oidc_jwks_url="https://id.example.org/jwks", oidc_require_mfa=False,
        )
