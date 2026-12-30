"""Cross-batch, time-window correlation rules for SOC telemetry."""
import hashlib
from collections import defaultdict
from datetime import UTC, datetime
from uuid import uuid4


class CorrelationEngine:
    """Transparent correlation rules over persisted normalized events."""

    def __init__(self, auth_failure_threshold: int = 5):
        self.auth_failure_threshold = auth_failure_threshold

    @staticmethod
    def _fingerprint(rule_id: str, host: str, actor: str | None, events: list[dict]) -> str:
        bucket = datetime.now(UTC).strftime("%Y%m%d%H")
        anchor = min(events, key=lambda event: event["timestamp"])["event_id"]
        raw = "|".join((rule_id, host, actor or "", bucket, anchor))
        return hashlib.sha256(raw.encode()).hexdigest()

    @staticmethod
    def _alert(rule_id: str, title: str, severity: str, host: str, actor: str | None,
               events: list[dict], recommendations: list[str]) -> dict:
        fingerprint = CorrelationEngine._fingerprint(rule_id, host, actor, events)
        timestamps = [event["timestamp"] for event in events]
        return {
            "alert_id": str(uuid4()),
            "rule_id": rule_id,
            "title": title,
            "severity": severity,
            "host": host,
            "actor": actor,
            "event_count": len(events),
            "first_seen": min(timestamps),
            "last_seen": max(timestamps),
            "evidence_event_ids": [event["event_id"] for event in events],
            "recommendations": recommendations,
            "fingerprint": fingerprint,
        }

    def correlate(self, events: list[dict], new_event_ids: set[str] | None = None) -> list[dict]:
        alerts = []
        auth_groups = defaultdict(list)
        by_host = defaultdict(list)
        for event in events:
            by_host[event["host"]].append(event)
            if event["event_type"] == "authentication_failure":
                auth_groups[(event["host"], event.get("actor"))].append(event)

        for (host, actor), group in auth_groups.items():
            if new_event_ids is not None and not any(event["event_id"] in new_event_ids for event in group):
                continue
            if len(group) >= self.auth_failure_threshold:
                alerts.append(self._alert(
                    "CX-AUTH-001", "Correlated authentication failure burst", "high",
                    host, actor, group,
                    ["Validate the source and account owner.", "Review identity-provider and MFA logs.",
                     "Apply the approved account-protection playbook."],
                ))

        for host, group in by_host.items():
            if new_event_ids is not None and not any(event["event_id"] in new_event_ids for event in group):
                continue
            account = [e for e in group if e["event_type"] == "account_created"]
            privilege = [e for e in group if e["event_type"] == "privilege_escalation"]
            if account and privilege:
                related = account + privilege
                alerts.append(self._alert(
                    "CX-CORR-IDENTITY-002", "Account creation followed by privilege change",
                    "critical", host, account[-1].get("actor"), related,
                    ["Validate the account creation and privilege change against approved requests.",
                     "Review identity audit logs and disable unauthorized access using the approved workflow."],
                ))
            malware = [e for e in group if e["event_type"] == "malware_detected"]
            disabled = [e for e in group if e["event_type"] == "security_control_disabled"]
            if malware and disabled:
                related = malware + disabled
                alerts.append(self._alert(
                    "CX-CORR-CONTROL-003", "Malware activity correlated with disabled security control",
                    "critical", host, None, related,
                    ["Escalate as a high-priority incident.", "Preserve endpoint evidence and use the approved EDR isolation workflow.",
                     "Verify security controls are restored by authorized responders."],
                ))
        return alerts
