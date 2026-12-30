from uuid import uuid4

from fastapi.testclient import TestClient

from cyberagent_x.api import app

client = TestClient(app)


def test_telemetry_ingestion_detects_authentication_failure_burst_and_deduplicates():
    prefix = str(uuid4())
    host = "web-" + prefix[:10]
    events = [
        {
            "event_id": f"{prefix}-{index}",
            "timestamp": f"2026-12-30T10:0{index}:00Z",
            "source": "test-collector",
            "event_type": "authentication_failure",
            "severity": "medium",
            "host": host,
            "actor": "user-42",
            "message": "Authentication failed",
            "attributes": {},
        }
        for index in range(5)
    ]
    response = client.post("/api/v1/telemetry/events", json={"events": events})
    assert response.status_code == 202
    payload = response.json()
    assert payload["accepted_count"] == 5
    assert payload["duplicate_count"] == 0
    assert payload["alert_count"] == 1
    assert payload["alerts"][0]["rule_id"] == "CX-AUTH-001"

    repeated = client.post("/api/v1/telemetry/events", json={"events": events})
    assert repeated.status_code == 202
    assert repeated.json()["accepted_count"] == 0
    assert repeated.json()["duplicate_count"] == 5
    assert repeated.json()["alert_count"] == 0


def test_telemetry_ingestion_redacts_secrets_before_persistence():
    event_id = str(uuid4())
    response = client.post("/api/v1/telemetry/events", json={"events": [{
        "event_id": event_id,
        "timestamp": "2026-12-30T10:00:00Z",
        "source": "test-collector",
        "event_type": "process_execution",
        "host": "workstation-01",
        "message": "process started password=example-secret",
    }]})
    assert response.status_code == 202
    rows = client.get("/api/v1/telemetry/events?limit=500").json()
    stored = next(item for item in rows if item["event_id"] == event_id)
    assert "example-secret" not in stored["message"]
    assert "[REDACTED]" in stored["message"]


def test_telemetry_rejects_invalid_timestamp_and_extra_fields():
    base = {
        "event_id": str(uuid4()),
        "timestamp": "not-a-date",
        "source": "test-collector",
        "event_type": "process_execution",
        "host": "host-01",
        "message": "process started",
    }
    assert client.post("/api/v1/telemetry/events", json={"events": [base]}).status_code == 422
    base["timestamp"] = "2026-12-30T10:00:00Z"
    base["unexpected"] = "not allowed"
    assert client.post("/api/v1/telemetry/events", json={"events": [base]}).status_code == 422


def test_telemetry_batch_rejects_repeated_event_ids():
    event = {
        "event_id": "same-id",
        "timestamp": "2026-12-30T10:00:00Z",
        "source": "test-collector",
        "event_type": "process_execution",
        "host": "host-01",
        "message": "process started",
    }
    response = client.post("/api/v1/telemetry/events", json={"events": [event, event]})
    assert response.status_code == 422
