from fastapi.testclient import TestClient

from cyberagent_x.api import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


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
            "evidence": "A local fixture contains a string-built SQL query.",
            "file_path": "app/db.py",
        }],
    }
    response = client.post("/api/v1/assessments", json=payload)
    assert response.status_code == 201
    report = response.json()
    assert report["finding_count"] == 1
    assert report["findings"][0]["risk_score"] == 7.2
    assert "Use parameterized queries or prepared statements." in report["findings"][0]["recommendations"]
    fetched = client.get(f"/api/v1/assessments/{report['assessment_id']}")
    assert fetched.status_code == 200
    assert fetched.json()["assessment_id"] == report["assessment_id"]


def test_unauthorized_scope_is_rejected():
    payload = {"project_name": "no-auth", "scope": {"authorized": False}, "findings": []}
    response = client.post("/api/v1/assessments", json=payload)
    assert response.status_code == 403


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
    response = client.post("/api/v1/assessments", json=payload)
    assert response.status_code == 422


def test_unknown_assessment_returns_404():
    response = client.get("/api/v1/assessments/not-a-real-id")
    assert response.status_code == 404


def test_assessment_list_endpoint():
    response = client.get("/api/v1/assessments?limit=10")
    assert response.status_code == 200
    assert isinstance(response.json(), list)
