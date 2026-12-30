"""Bounded STIX 2.1 indicator import and MITRE ATT&CK relationship extraction."""
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_IPV4 = re.compile(r"\[ipv4-addr:value\s*=\s*'([^']+)'\]")
_DOMAIN = re.compile(r"\[domain-name:value\s*=\s*'([^']+)'\]")
_SHA256 = re.compile(r"\[file:hashes\.'SHA-256'\s*=\s*'([A-Fa-f0-9]{64})'\]")


class ThreatIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")
    stix_id: str = Field(min_length=1, max_length=240)
    indicator_type: str
    value: str = Field(min_length=1, max_length=512)
    name: str
    severity: str
    attack_ids: list[str] = Field(default_factory=list)
    source: str = "stix-bundle"
    valid_until: str | None = None


def parse_stix_bundle(bundle: dict[str, Any]) -> list[ThreatIndicator]:
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("Expected a STIX 2.1 bundle with an objects array")
    objects = bundle["objects"]
    if len(objects) > 2000:
        raise ValueError("STIX bundle exceeds 2000 objects")
    attack_patterns = {}
    relationships = {}
    for item in objects:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "attack-pattern":
            for ref in item.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and re.fullmatch(r"T\d{4}(?:\.\d{3})?", str(ref.get("external_id", ""))):
                    attack_patterns[item.get("id")] = ref["external_id"]
        if item.get("type") == "relationship" and item.get("relationship_type") == "indicates":
            relationships.setdefault(item.get("source_ref"), []).append(item.get("target_ref"))
    result = []
    for item in objects:
        if item.get("type") != "indicator":
            continue
        pattern = item.get("pattern", "")
        match = _IPV4.fullmatch(pattern) or _DOMAIN.fullmatch(pattern) or _SHA256.fullmatch(pattern)
        if not match:
            continue
        if _IPV4.fullmatch(pattern):
            kind = "ipv4"
        elif _DOMAIN.fullmatch(pattern):
            kind = "domain"
        else:
            kind = "sha256"
        labels = item.get("labels", [])
        severity = "critical" if "malicious-activity" in labels else "high"
        attack_ids = sorted({
            attack_patterns[target]
            for target in relationships.get(item.get("id"), [])
            if target in attack_patterns
        })
        result.append(ThreatIndicator(
            stix_id=item.get("id", ""),
            indicator_type=kind,
            value=match.group(1).lower() if kind in {"domain", "sha256"} else match.group(1),
            name=str(item.get("name") or item.get("id") or "STIX indicator")[:240],
            severity=severity,
            attack_ids=attack_ids,
            valid_until=item.get("valid_until"),
        ))
    return result


def match_telemetry_events(events: list[dict[str, Any]], indicators: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Match imported indicators against bounded normalized event fields."""
    from datetime import UTC, datetime
    from uuid import uuid4

    matches = []
    for event in events:
        message = event.get("message", "").lower()
        candidates = {
            str(event.get("source_ip") or "").lower(),
            str(event.get("destination_ip") or "").lower(),
            message,
            *(str(value).lower() for value in event.get("attributes", {}).values()),
        }
        for indicator in indicators:
            value = indicator["value"].lower()
            matched = False
            if indicator["indicator_type"] == "ipv4":
                matched = value in candidates or bool(re.search(r"(?<![0-9.])" + re.escape(value) + r"(?![0-9.])", message))
            elif indicator["indicator_type"] in {"domain", "sha256"}:
                matched = any(value in candidate for candidate in candidates)
            if matched:
                matches.append({
                    "match_id": str(uuid4()),
                    "indicator_id": indicator["indicator_id"],
                    "event_id": event["event_id"],
                    "host": event["host"],
                    "matched_at": datetime.now(UTC).isoformat(),
                    "attack_ids": indicator["attack_ids"],
                })
    return matches
