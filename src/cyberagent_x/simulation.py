"""Data-only synthetic attack lifecycle simulation and defensive correlation."""
from collections import defaultdict
from typing import Any, ClassVar
from uuid import uuid4

from .agents import NormalizedFinding, RiskAgent
from .schemas import SimulationEventInput


class ScenarioSimulator:
    """Processes synthetic event records only; it never executes attacks or sends traffic."""

    name = "scenario_simulator"

    RULES: ClassVar[dict[str, dict[str, Any]]] = {
        "auth_failure_burst": {
            "stage": "Initial Access",
            "technique_id": "T1110",
            "title": "Repeated authentication failures",
            "severity": "high",
            "recommendations": [
                "Review authentication logs and affected accounts.",
                "Apply rate limits and MFA where appropriate.",
            ],
        },
        "suspicious_process_launch": {
            "stage": "Execution",
            "technique_id": "T1059",
            "title": "Unusual process execution pattern",
            "severity": "high",
            "recommendations": [
                "Review process lineage and endpoint telemetry.",
                "Validate whether the process was expected and approved.",
            ],
        },
        "privilege_change": {
            "stage": "Privilege Escalation",
            "technique_id": "T1098",
            "title": "Unexpected account privilege change",
            "severity": "critical",
            "recommendations": [
                "Verify the change with the system owner.",
                "Revoke unauthorized privileges and review privileged-account audit logs.",
            ],
        },
        "sensitive_file_access": {
            "stage": "Collection",
            "technique_id": "T1005",
            "title": "Unusual access to sensitive files",
            "severity": "medium",
            "recommendations": [
                "Review file access authorization and data classification.",
                "Check whether the access matches an approved business process.",
            ],
        },
        "large_outbound_transfer": {
            "stage": "Exfiltration",
            "technique_id": "T1041",
            "title": "Unusual outbound data transfer",
            "severity": "high",
            "recommendations": [
                "Review egress telemetry and destination reputation.",
                "Preserve relevant logs and follow the incident response process.",
            ],
        },
        "security_control_disabled": {
            "stage": "Defense Evasion",
            "technique_id": "T1562",
            "title": "Security control disabled unexpectedly",
            "severity": "high",
            "recommendations": [
                "Restore the approved security control.",
                "Review administrative activity and change-management records.",
            ],
        },
    }

    AGENTS: ClassVar[list[str]] = [
        "scenario_simulator",
        "detection",
        "risk",
        "correlation",
        "reporting",
    ]

    def run(
        self, events: list[SimulationEventInput]
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
        alerts = []
        chains: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
        risk_agent = RiskAgent()
        for event in events:
            rule = self.RULES[event.event_type]
            finding = NormalizedFinding(
                id=event.event_id,
                title=rule["title"],
                cwe=None,
                severity=rule["severity"],
                confidence=event.confidence,
                source="synthetic-lab-simulator",
                evidence=event.description,
                file_path=None,
            )
            score, level = risk_agent.score(finding)
            alerts.append({
                "alert_id": str(uuid4()),
                "event_id": event.event_id,
                "timestamp": event.timestamp,
                "stage": rule["stage"],
                "technique_id": rule["technique_id"],
                "title": rule["title"],
                "actor": event.actor,
                "asset": event.asset,
                "severity": rule["severity"],
                "confidence": event.confidence,
                "risk_score": score,
                "risk_level": level,
                "evidence": event.description,
                "recommendations": rule["recommendations"],
            })
            chains[(event.actor, event.asset)].append({
                "event_id": event.event_id,
                "stage": rule["stage"],
                "technique_id": rule["technique_id"],
            })
        correlated = []
        for (actor, asset), sequence in chains.items():
            stages = list(dict.fromkeys(item["stage"] for item in sequence))
            if len(stages) >= 3:
                correlated.append({
                    "actor": actor,
                    "asset": asset,
                    "stage_count": len(stages),
                    "stages": stages,
                    "event_ids": [item["event_id"] for item in sequence],
                    "note": "Synthetic correlation only; validate against real telemetry before attribution.",
                })
        levels = ("critical", "high", "medium", "low", "info")
        summary = {
            level: sum(1 for item in alerts if item["risk_level"] == level)
            for level in levels
        }
        return alerts, correlated, summary
