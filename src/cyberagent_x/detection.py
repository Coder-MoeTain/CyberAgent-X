"""Deterministic detection rules for normalized defensive telemetry."""
from collections import defaultdict
from uuid import uuid4

from .schemas import TelemetryAlert, TelemetryEventInput


class TelemetryDetectionEngine:
    """Small transparent starter rule set; tune thresholds with labeled local data."""

    AUTH_FAILURE_THRESHOLD = 5

    def detect(self, events: list[TelemetryEventInput]) -> list[TelemetryAlert]:
        alerts: list[TelemetryAlert] = []
        failures: dict[tuple[str, str], list[TelemetryEventInput]] = defaultdict(list)
        for event in events:
            if event.event_type == "authentication_failure":
                failures[(event.host, event.actor or "unknown")].append(event)

        for (host, actor), group in failures.items():
            if len(group) >= self.AUTH_FAILURE_THRESHOLD:
                alerts.append(TelemetryAlert(
                    alert_id=str(uuid4()),
                    rule_id="CX-AUTH-001",
                    title="Repeated authentication failures",
                    severity="high",
                    host=host,
                    actor=None if actor == "unknown" else actor,
                    event_count=len(group),
                    first_seen=min(item.timestamp for item in group),
                    last_seen=max(item.timestamp for item in group),
                    evidence_event_ids=[item.event_id for item in group],
                    recommendations=[
                        "Verify the account owner and source context.",
                        "Review identity-provider logs and MFA outcomes.",
                        "Apply the organization's approved account-protection playbook.",
                    ],
                ))

        rule_map = {
            "malware_detected": (
                "CX-ENDPOINT-001", "Malware detection reported", "critical",
                ["Isolate the affected endpoint using the approved EDR workflow.", "Preserve endpoint evidence and begin incident triage."],
            ),
            "privilege_escalation": (
                "CX-IDENTITY-002", "Privilege escalation event", "high",
                ["Validate the change against an approved change request.", "Review privileged identity and session activity."],
            ),
            "security_control_disabled": (
                "CX-CONTROL-001", "Security control disabled", "critical",
                ["Verify whether the change was authorized.", "Restore the control through the approved change process."],
            ),
            "suspicious_process": (
                "CX-ENDPOINT-002", "Suspicious process activity", "medium",
                ["Review process lineage, signer, parent process, and endpoint context.", "Escalate if corroborating evidence is present."],
            ),
            "account_created": (
                "CX-IDENTITY-003", "New account created", "medium",
                ["Validate account creation against identity governance records.", "Review assigned roles and authentication policy."],
            ),
        }
        for event in events:
            rule = rule_map.get(event.event_type)
            if event.event_type == "data_transfer":
                try:
                    byte_count = int(event.attributes.get("bytes", "0"))
                except ValueError:
                    byte_count = 0
                if byte_count >= 10_000_000:
                    rule = (
                        "CX-NET-001", "Large outbound data transfer reported", "high",
                        ["Validate destination, business purpose, and data classification.", "Follow the approved data-loss incident workflow if unauthorized."],
                    )
            if rule is None:
                continue
            rule_id, title, severity, recommendations = rule
            alerts.append(TelemetryAlert(
                alert_id=str(uuid4()),
                rule_id=rule_id,
                title=title,
                severity=severity,
                host=event.host,
                actor=event.actor,
                event_count=1,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
                evidence_event_ids=[event.event_id],
                recommendations=recommendations,
            ))
        return alerts
