from uuid import uuid4

from fastapi.testclient import TestClient

from cyberagent_x.api import app
from cyberagent_x.cef import parse_cef_lines

client = TestClient(app)


def test_cef_parser_normalizes_header_extension_and_severity():
    line = (
        "CEF:0|Vendor|Product|1.0|1001|Failed login|8|"
        "src=203.0.113.8 suser=alice dvchost=auth-01 msg=authentication failure"
    )
    event = parse_cef_lines([line], "cef-gateway")[0]
    assert event.event_type == "authentication_failure"
    assert event.severity == "high"
    assert event.host == "auth-01"
    assert event.actor == "alice"
    assert event.source_ip == "203.0.113.8"
    assert event.attributes["signature_id"] == "1001"


def test_cef_api_imports_records_and_generates_alert():
    unique = str(uuid4())
    lines = [
        (
            f"CEF:0|Vendor|Product|1.0|1001|Failed login|8|"
            f"src=203.0.113.8 suser=alice dvchost=auth-{unique[:8]} "
            f"msg=authentication failure externalId={index}"
        )
        for index in range(5)
    ]
    response = client.post(
        "/api/v1/telemetry/cef",
        json={"source": "cef-gateway", "lines": lines},
    )
    assert response.status_code == 202
    payload = response.json()
    assert payload["accepted_count"] == 5
    assert payload["alert_count"] == 1
    assert payload["alerts"][0]["rule_id"] == "CX-AUTH-001"


def test_cef_api_rejects_malformed_records():
    response = client.post(
        "/api/v1/telemetry/cef",
        json={"source": "cef-gateway", "lines": ["not-a-cef-record"]},
    )
    assert response.status_code == 422
