from fastapi.testclient import TestClient

from cyberagent_x.api import app

client = TestClient(app)


def test_health_and_dashboard():
    assert client.get("/health").json()["status"] == "ok"
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert "CyberAgent-X" in dashboard.text


def test_assessment_pipeline_and_persistence():
    payload = {
        "project_name": "fixture-app",
        "scope": {"mode": "source_only", "authorized": True},
        "findings": [{
            "id": "F-001",
            "title": "Potential SQL injection",
            "cwe": "CWE-89",
            "severity": "high",
            "confidence": 0.9,
            "source": "fixture",
            "evidence": "A local fixture contains a string-built SQL query and password=demo-secret.",
            "file_path": "app/db.py",
        }],
    }
    response = client.post("/api/v1/assessments", json=payload)
    assert response.status_code == 201
    report = response.json()
    assert report["finding_count"] == 1
    assert report["findings"][0]["risk_score"] == 7.2
    assert "demo-secret" not in report["findings"][0]["evidence"]
    assert any(event["event"] == "evidence.secrets_redacted" for event in report["audit_events"])
    assert report["findings"][0]["risk_level"] == "high"
    assert "Use parameterized queries or prepared statements." in report["findings"][0]["recommendations"]
    fetched = client.get(f"/api/v1/assessments/{report['assessment_id']}")
    assert fetched.status_code == 200
    assert fetched.json()["assessment_id"] == report["assessment_id"]
    exported = client.get(f"/api/v1/assessments/{report['assessment_id']}/export")
    assert exported.status_code == 200
    assert exported.json()["assessment_id"] == report["assessment_id"]


def test_scanner_import_endpoint():
    payload = {
        "project_name": "fixture-import",
        "scope": {"mode": "evidence_only", "authorized": True},
        "report": {
            "results": [{
                "check_id": "python.sql-injection",
                "path": "src/db.py",
                "extra": {
                    "severity": "ERROR",
                    "message": "Possible SQL injection",
                    "metadata": {"cwe": ["CWE-89"], "confidence": "HIGH"},
                },
            }]
        },
    }
    response = client.post("/api/v1/imports/semgrep", json=payload)
    assert response.status_code == 201
    assert response.json()["finding_count"] == 1


def test_unauthorized_scope_is_rejected():
    payload = {"project_name": "no-auth", "scope": {"authorized": False}, "findings": []}
    assert client.post("/api/v1/assessments", json=payload).status_code == 403
    import_payload = {
        "project_name": "no-auth",
        "scope": {"authorized": False},
        "report": {"results": []},
    }
    assert client.post("/api/v1/imports/semgrep", json=import_payload).status_code == 403


def test_invalid_path_is_rejected():
    payload = {
        "project_name": "bad-path",
        "scope": {"authorized": True},
        "findings": [{
            "id": "F-1", "title": "Bad path", "severity": "low",
            "confidence": 0.5, "source": "test", "evidence": "fixture",
            "file_path": "../../etc/passwd",
        }],
    }
    assert client.post("/api/v1/assessments", json=payload).status_code == 422


def test_unknown_assessment_returns_404():
    assert client.get("/api/v1/assessments/not-a-real-id").status_code == 404


def test_assessment_list_endpoint():
    response = client.get("/api/v1/assessments?limit=10")
    assert response.status_code == 200
    assert isinstance(response.json(), list)



def test_ai_failure_does_not_block_assessment(monkeypatch):
    import httpx

    from cyberagent_x import api

    monkeypatch.setattr(api.settings, "ai_enabled", True)

    def fail_analysis(findings, summary):
        raise httpx.ConnectError("local Ollama unavailable")

    monkeypatch.setattr(api.ai_agent, "analyze", fail_analysis)
    payload = {
        "project_name": "ai-fallback-fixture",
        "scope": {"mode": "evidence_only", "authorized": True},
        "findings": [],
    }
    response = client.post("/api/v1/assessments", json=payload)
    assert response.status_code == 201
    assert response.json()["ai_analysis"] is None
    assert any(
        event["event"] == "ai.analysis.failed"
        for event in response.json()["audit_events"]
    )



def test_scanner_import_finding_limit_is_enforced():
    payload = {
        "project_name": "large-fixture",
        "scope": {"mode": "evidence_only", "authorized": True},
        "report": {
            "results": [
                {
                    "check_id": "fixture.rule",
                    "path": "src/app.py",
                    "extra": {"severity": "WARNING", "message": "Fixture finding"},
                }
                for _ in range(501)
            ]
        },
    }
    response = client.post("/api/v1/imports/semgrep", json=payload)
    assert response.status_code == 413



def test_synthetic_simulation_requires_isolated_authorized_scope():
    payload = {
        "project_name": "sim-test",
        "scenario_name": "fixture",
        "scope": {"mode": "source_only", "authorized": True},
        "events": [{
            "event_id": "EV-1",
            "timestamp": "2026-12-30T10:00:00Z",
            "event_type": "auth_failure_burst",
            "actor": "test-actor",
            "asset": "test-app",
            "description": "Synthetic test event",
        }],
    }
    assert client.post("/api/v1/simulations", json=payload).status_code == 422
    payload["scope"]["mode"] = "isolated_lab"
    payload["scope"]["authorized"] = False
    assert client.post("/api/v1/simulations", json=payload).status_code == 403


def test_synthetic_simulation_detects_and_correlates_lifecycle():
    payload = {
        "project_name": "sim-test",
        "scenario_name": "fixture",
        "scope": {"mode": "isolated_lab", "authorized": True},
        "events": [
            {
                "event_id": "EV-1",
                "timestamp": "2026-12-30T10:00:00Z",
                "event_type": "auth_failure_burst",
                "actor": "test-actor",
                "asset": "test-app",
                "description": "Repeated authentication failures in synthetic fixture.",
                "confidence": 0.9,
            },
            {
                "event_id": "EV-2",
                "timestamp": "2026-12-30T10:02:00Z",
                "event_type": "suspicious_process_launch",
                "actor": "test-actor",
                "asset": "test-app",
                "description": "Unexpected process event in synthetic fixture.",
                "confidence": 0.8,
            },
            {
                "event_id": "EV-3",
                "timestamp": "2026-12-30T10:04:00Z",
                "event_type": "privilege_change",
                "actor": "test-actor",
                "asset": "test-app",
                "description": "Unexpected role change in synthetic fixture.",
                "confidence": 0.9,
            },
        ],
    }
    response = client.post("/api/v1/simulations", json=payload)
    assert response.status_code == 201
    report = response.json()
    assert report["simulated"] is True
    assert report["event_count"] == 3
    assert report["alert_count"] == 3
    assert len(report["correlated_chains"]) == 1
    assert report["correlated_chains"][0]["stage_count"] == 3
    fetched = client.get(f"/api/v1/simulations/{report['simulation_id']}")
    assert fetched.status_code == 200
    assert fetched.json()["simulation_id"] == report["simulation_id"]
