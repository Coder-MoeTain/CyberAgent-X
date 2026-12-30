from uuid import uuid4

from fastapi.testclient import TestClient

from cyberagent_x.api import app
from cyberagent_x.threat_intel import parse_stix_bundle

client = TestClient(app)


def _bundle(ip: str):
    indicator_id = "indicator--" + uuid4().hex
    attack_id = "attack-pattern--" + uuid4().hex
    return {
        "type": "bundle",
        "id": "bundle--" + uuid4().hex,
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": "2026-12-30T10:00:00Z",
                "modified": "2026-12-30T10:00:00Z",
                "name": "Known malicious test IP",
                "pattern_type": "stix",
                "pattern": f"[ipv4-addr:value = '{ip}']",
                "valid_from": "2026-12-30T10:00:00Z",
                "labels": ["malicious-activity"],
            },
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": attack_id,
                "created": "2026-12-30T10:00:00Z",
                "modified": "2026-12-30T10:00:00Z",
                "name": "Command and Control",
                "external_references": [{
                    "source_name": "mitre-attack",
                    "external_id": "T1071",
                }],
            },
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": "relationship--" + uuid4().hex,
                "created": "2026-12-30T10:00:00Z",
                "modified": "2026-12-30T10:00:00Z",
                "relationship_type": "indicates",
                "source_ref": indicator_id,
                "target_ref": attack_id,
            },
        ],
    }


def test_stix_import_extracts_indicator_and_mitre_attack_mapping():
    bundle = _bundle("203.0.113.77")
    parsed = parse_stix_bundle(bundle)
    assert len(parsed) == 1
    assert parsed[0].indicator_type == "ipv4"
    assert parsed[0].attack_ids == ["T1071"]

    response = client.post("/api/v1/intel/stix", json={"bundle": bundle})
    assert response.status_code == 202
    assert response.json()["imported_count"] == 1


def test_threat_intel_matches_normalized_telemetry_and_exposes_attack_mapping():
    ip = "198.51.100.88"
    imported = client.post("/api/v1/intel/stix", json={"bundle": _bundle(ip)})
    assert imported.status_code == 202

    event_id = "intel-event-" + uuid4().hex
    ingested = client.post("/api/v1/telemetry/events", json={"events": [{
        "event_id": event_id,
        "timestamp": "2026-12-30T10:00:00Z",
        "source": "test-collector",
        "event_type": "network_connection",
        "severity": "medium",
        "host": "intel-host",
        "source_ip": ip,
        "message": "outbound connection observed",
    }]})
    assert ingested.status_code == 202

    matched = client.post("/api/v1/intel/match?minutes=15")
    assert matched.status_code == 200
    results = matched.json()["new_matches"]
    assert any(item["event_id"] == event_id and "T1071" in item["attack_ids"] for item in results)


def test_stix_import_rejects_non_bundle():
    response = client.post("/api/v1/intel/stix", json={"bundle": {"type": "indicator"}})
    assert response.status_code == 422
