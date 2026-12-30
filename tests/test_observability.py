from fastapi.testclient import TestClient

from cyberagent_x.api import app

client = TestClient(app)


def test_liveness_and_readiness_endpoints():
    live = client.get("/health/live")
    assert live.status_code == 200
    assert live.json()["status"] == "alive"
    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["ready"] is True
    assert ready.json()["database_integrity"] == "ok"


def test_prometheus_metrics_expose_request_counters():
    client.get("/health/live")
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "cyberagent_http_requests_total" in response.text
    assert "cyberagent_http_request_duration_seconds" in response.text
