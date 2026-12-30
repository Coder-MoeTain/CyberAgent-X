"""Deterministic defensive agents; no exploit or network execution is performed."""
from dataclasses import asdict, dataclass
from typing import Any, ClassVar

from .schemas import FindingInput


@dataclass
class NormalizedFinding:
    id: str
    title: str
    cwe: str | None
    severity: str
    confidence: float
    source: str
    evidence: str
    file_path: str | None


class IntakeAgent:
    name = "intake"

    def run(self, findings: list[FindingInput]) -> list[NormalizedFinding]:
        return [NormalizedFinding(**item.model_dump()) for item in findings]


class ThreatIntelAgent:
    """Avoid claiming ATT&CK behavior from a CWE weakness alone."""

    name = "threat_intel"

    def run(self, finding: NormalizedFinding) -> list[str]:
        if finding.cwe:
            return [
                (
                    f"{finding.cwe} is a weakness classification; map ATT&CK techniques "
                    "only when separate behavioral evidence supports the mapping."
                )
            ]
        return ["No CWE identifier supplied; manual threat-context review is required."]


class RiskAgent:
    """Transparent severity/confidence score from 0 to 10."""

    name = "risk"
    BASE: ClassVar[dict[str, float]] = {
        "critical": 10.0,
        "high": 8.0,
        "medium": 5.0,
        "low": 2.5,
        "info": 1.0,
    }

    def score(self, finding: NormalizedFinding) -> tuple[float, str]:
        score = round(self.BASE[finding.severity] * finding.confidence, 2)
        if score >= 9.0:
            level = "critical"
        elif score >= 7.0:
            level = "high"
        elif score >= 4.0:
            level = "medium"
        elif score >= 1.5:
            level = "low"
        else:
            level = "info"
        return score, level


class ResponseAgent:
    name = "response"

    GUIDANCE: ClassVar[dict[str, list[str]]] = {
        "CWE-89": [
            "Use parameterized queries or prepared statements.",
            "Add database least-privilege controls.",
            "Add regression tests for untrusted input.",
        ],
        "CWE-79": [
            "Apply context-aware output encoding.",
            "Use a restrictive Content Security Policy as defense in depth.",
            "Add tests for untrusted output contexts.",
        ],
        "CWE-22": [
            "Canonicalize and constrain paths to an approved base directory.",
            "Reject traversal sequences and test platform-specific path behavior.",
        ],
        "CWE-287": [
            "Use a vetted authentication framework.",
            "Enforce MFA where appropriate and test authorization separately.",
        ],
    }
    DEFAULT: ClassVar[list[str]] = [
        "Review the evidence manually.",
        "Apply secure coding and configuration practices.",
        "Add a regression test for the reported condition.",
    ]

    def run(self, finding: NormalizedFinding) -> list[str]:
        return list(self.GUIDANCE.get(finding.cwe or "", self.DEFAULT))


class ReportingAgent:
    name = "reporting"

    def run(self, items: list[dict[str, Any]]) -> dict[str, int]:
        levels = ("critical", "high", "medium", "low", "info")
        return {
            level: sum(1 for item in items if item["risk_level"] == level)
            for level in levels
        }


class Orchestrator:
    """Sequential, auditable workflow for supplied evidence only."""

    AGENTS: ClassVar[list[str]] = [
        "intake",
        "threat_intel",
        "risk",
        "response",
        "reporting",
    ]

    def __init__(self):
        self.intake = IntakeAgent()
        self.threat = ThreatIntelAgent()
        self.risk = RiskAgent()
        self.response = ResponseAgent()
        self.reporting = ReportingAgent()

    def execute(self, findings: list[FindingInput]) -> tuple[list[dict[str, Any]], dict[str, int]]:
        normalized = self.intake.run(findings)
        results = []
        for finding in normalized:
            score, level = self.risk.score(finding)
            results.append({
                **asdict(finding),
                "risk_score": score,
                "risk_level": level,
                "threat_mappings": self.threat.run(finding),
                "recommendations": self.response.run(finding),
            })
        return results, self.reporting.run(results)
