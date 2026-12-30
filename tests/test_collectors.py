from uuid import uuid4

from fastapi.testclient import TestClient

from cyberagent_x.api import app
from cyberagent_x.syslog import parse_syslog_lines

client = TestClient(app)


def test_rfc5424_syslog_parser_extracts_host_and_auth_failure():
    line = '<auth>1 2026-12-30T10:00:00Z auth-01 sshd 123 ID47 - Failed password for invalid user admin'
    event = parse_syslog_lines([line], "syslog-gateway")[0]
    assert event.host == "auth-01"
    assert event.event_type == "authentication_failure"
    assert event.attributes["application"] == "sshd"


def test_rfc3164_syslog_parser_accepts_legacy_records():
    line = '<34>Dec 30 10:00:00 edge-01 sshd[123]: Failed password for root'
    event = parse_syslog_lines([line], "legacy-relay")[0]
    assert event.host == "edge-01"
    assert event.event_type == "authentication_failure"


def test_syslog_api_ingests_records_and_rejects_bad_pri():
    response = client.post("/api/v1/telemetry/syslog", json={
        "source": "test-relay",
        "lines": [f"<34>1 2026-12-30T10:00:00Z host-{uuid4().hex[:6]} sshd 1 ID - Failed password"],
    })
    assert response.status_code == 202
    assert response.json()["accepted_count"] == 1
    invalid = client.post("/api/v1/telemetry/syslog", json={
        "source": "test-relay", "lines": ["<999>invalid"],
    })
    assert invalid.status_code == 422


def test_windows_event_ingestion_uses_shared_detection_pipeline():
    event_id = "windows-" + uuid4().hex
    response = client.post("/api/v1/telemetry/windows-events", json={"events": [{
        "event_id": event_id,
        "timestamp": "2026-12-30T10:00:00Z",
        "source": "windows-eventlog",
        "event_type": "privilege_escalation",
        "severity": "high",
        "host": "dc-01",
        "message": "Windows security event 4672",
        "attributes": {"channel": "Security", "event_id": "4672"},
    }]})
    assert response.status_code == 202
    assert response.json()["accepted_count"] == 1
    assert response.json()["alerts"][0]["rule_id"] == "CX-IDENTITY-002"
