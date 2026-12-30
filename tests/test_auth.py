from fastapi.testclient import TestClient

from cyberagent_x import auth
from cyberagent_x.api import app
from cyberagent_x.config import Settings

client = TestClient(app)


def test_production_settings_require_authentication_and_distinct_strong_tokens():
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Settings(environment="production")
    configured = Settings(
        environment="production",
        auth_enabled=True,
        api_tokens={
            "admin": "a" * 40,
            "analyst": "b" * 40,
            "viewer": "c" * 40,
        },
    )
    assert configured.auth_enabled is True


def test_read_and_write_roles_are_enforced(monkeypatch):
    monkeypatch.setattr(
        auth,
        "get_settings",
        lambda: Settings(
            auth_enabled=True,
            api_tokens={
                "admin": "admin-secret-token",
                "analyst": "analyst-secret-token",
                "viewer": "viewer-secret-token",
            },
        ),
    )

    assert client.get("/api/v1/assessments").status_code == 401
    viewer = {"Authorization": "Bearer viewer-secret-token"}
    analyst = {"Authorization": "Bearer analyst-secret-token"}
    assert client.get("/api/v1/assessments", headers=viewer).status_code == 200
    assert client.post(
        "/api/v1/assessments",
        headers=viewer,
        json={
            "project_name": "rbac-test",
            "scope": {"authorized": True},
            "findings": [],
        },
    ).status_code == 403
    assert client.post(
        "/api/v1/assessments",
        headers=analyst,
        json={
            "project_name": "rbac-test",
            "scope": {"authorized": True},
            "findings": [],
        },
    ).status_code == 201


def test_invalid_bearer_token_is_rejected(monkeypatch):
    monkeypatch.setattr(
        auth,
        "get_settings",
        lambda: Settings(auth_enabled=True, api_tokens={"viewer": "valid-viewer-token"}),
    )
    response = client.get(
        "/api/v1/assessments",
        headers={"Authorization": "Bearer incorrect-token"},
    )
    assert response.status_code == 401
