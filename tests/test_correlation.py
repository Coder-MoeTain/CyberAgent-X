from uuid import uuid4

from fastapi.testclient import TestClient

from cyberagent_x.api import app

client = TestClient(app)


def _auth_event(event_id: str, minute: int):
    return {
        "event_id": event_id,
        "timestamp": f"2026-12-30T10:{minute:02d}:00Z",
        "source": "collector",
        "event_type": "authentication_failure",
        "severity": "medium",
        "host": "correlation-host",
        "actor": "alice",
        "message": "failed login",
        "attributes": {},
    }


def test_authentication_failures_correlate_across_separate_batches():
    prefix = uuid4().hex
    host = "correlation-" + prefix[:10]
    first_events = [_auth_event(f"{prefix}-a-{i}", i) for i in range(3)]
    for event in first_events:
        event["host"] = host
    first = client.post("/api/v1/telemetry/events", json={
        "events": first_events
    })
    assert first.status_code == 202
    assert first.json()["alert_count"] == 0

    second_events = [_auth_event(f"{prefix}-b-{i}", i + 3) for i in range(2)]
    for event in second_events:
        event["host"] = host
    second = client.post("/api/v1/telemetry/events", json={
        "events": second_events
    })
    assert second.status_code == 202
    alerts = second.json()["alerts"]
    assert any(item["rule_id"] == "CX-AUTH-001" for item in alerts)
    correlated = next(item for item in alerts if item["rule_id"] == "CX-CORR-AUTH-001")
    assert correlated["event_count"] == 5


def test_identity_chain_correlation_detects_account_then_privilege_change():
    host = "identity-" + uuid4().hex[:8]
    events = [
        {
            "event_id": uuid4().hex,
            "timestamp": "2026-12-30T10:00:00Z",
            "source": "collector",
            "event_type": "account_created",
            "severity": "medium",
            "host": host,
            "actor": "new-user",
            "message": "new account",
        },
        {
            "event_id": uuid4().hex,
            "timestamp": "2026-12-30T10:01:00Z",
            "source": "collector",
            "event_type": "privilege_escalation",
            "severity": "high",
            "host": host,
            "actor": "new-user",
            "message": "privilege granted",
        },
    ]
    response = client.post("/api/v1/telemetry/events", json={"events": events})
    assert response.status_code == 202
    assert any(item["rule_id"] == "CX-CORR-IDENTITY-002" for item in response.json()["alerts"])


def test_malware_and_disabled_control_correlation():
    host = "endpoint-" + uuid4().hex[:8]
    events = []
    for kind in ("malware_detected", "security_control_disabled"):
        events.append({
            "event_id": uuid4().hex,
            "timestamp": "2026-12-30T10:00:00Z",
            "source": "collector",
            "event_type": kind,
            "severity": "critical",
            "host": host,
            "message": kind,
        })
    response = client.post("/api/v1/telemetry/events", json={"events": events})
    assert response.status_code == 202
    assert any(item["rule_id"] == "CX-CORR-CONTROL-003" for item in response.json()["alerts"])
