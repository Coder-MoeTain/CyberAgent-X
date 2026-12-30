from uuid import uuid4

from fastapi.testclient import TestClient

from cyberagent_x.api import app, store

client = TestClient(app)


def _seed_alert():
    alert_id = uuid4().hex
    store.save_telemetry_alerts([{
        "alert_id": alert_id,
        "rule_id": "CX-TEST-001",
        "title": "Test security alert",
        "severity": "high",
        "host": "host-test",
        "actor": "analyst-test",
        "event_count": 1,
        "first_seen": "2026-12-30T10:00:00Z",
        "last_seen": "2026-12-30T10:00:00Z",
        "evidence_event_ids": [],
        "recommendations": ["Review evidence"],
        "fingerprint": "incident-test-" + alert_id,
    }])
    return alert_id


def test_incident_case_lifecycle_and_evidence_hash():
    alert_id = _seed_alert()
    created = client.post("/api/v1/incidents", json={
        "alert_id": alert_id,
        "title": "Investigate suspicious activity",
        "severity": "high",
        "description": "Analyst investigation required.",
        "assignee": "analyst-1",
    })
    assert created.status_code == 201
    incident_id = created.json()["incident_id"]

    invalid = client.patch(f"/api/v1/incidents/{incident_id}", json={"status": "resolved"})
    assert invalid.status_code == 409

    triaged = client.patch(f"/api/v1/incidents/{incident_id}", json={"status": "triaged"})
    assert triaged.status_code == 200
    progress = client.patch(f"/api/v1/incidents/{incident_id}", json={"status": "in_progress"})
    assert progress.status_code == 200
    resolved = client.patch(f"/api/v1/incidents/{incident_id}", json={
        "status": "resolved", "resolution": "False positive confirmed by analyst."
    })
    assert resolved.status_code == 200

    evidence = client.post(f"/api/v1/incidents/{incident_id}/evidence", json={
        "evidence_type": "log",
        "source": "collector-01",
        "content": "login failed password=example-secret",
    })
    assert evidence.status_code == 201
    item = evidence.json()
    assert len(item["content_sha256"]) == 64
    assert "example-secret" not in item["content"]
    assert "[REDACTED]" in item["content"]

    listed = client.get(f"/api/v1/incidents/{incident_id}/evidence")
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    activity = client.get(f"/api/v1/incidents/{incident_id}/activity")
    assert activity.status_code == 200
    assert len(activity.json()) >= 4


def test_incident_requires_existing_alert_and_prevents_duplicate_case():
    missing = client.post("/api/v1/incidents", json={
        "alert_id": "missing-" + uuid4().hex,
        "title": "No alert",
        "severity": "low",
        "description": "Must reject.",
    })
    assert missing.status_code == 404

    alert_id = _seed_alert()
    payload = {
        "alert_id": alert_id,
        "title": "Duplicate case",
        "severity": "medium",
        "description": "Duplicate guard test.",
    }
    assert client.post("/api/v1/incidents", json=payload).status_code == 201
    assert client.post("/api/v1/incidents", json=payload).status_code == 409
