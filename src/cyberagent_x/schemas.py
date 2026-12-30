"""Validated API and agent data contracts."""
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severity = Literal["critical", "high", "medium", "low", "info"]


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["source_only", "evidence_only", "isolated_lab"] = "source_only"
    authorized: bool
    target_label: str = Field(default="local-project", min_length=1, max_length=120)


class FindingInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=80)
    title: str = Field(min_length=1, max_length=240)
    cwe: str | None = Field(default=None, pattern=r"^CWE-[0-9]{1,5}$")
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    source: str = Field(min_length=1, max_length=80)
    evidence: str = Field(min_length=1, max_length=4000)
    file_path: str | None = Field(default=None, max_length=500)

    @field_validator("file_path")
    @classmethod
    def reject_absolute_or_traversal_path(cls, value: str | None) -> str | None:
        if value:
            normalized = value.replace("\\", "/")
            if normalized.startswith("/") or ".." in normalized.split("/"):
                raise ValueError("file_path must be a relative path without traversal")
        return value


class AssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_name: str = Field(min_length=1, max_length=120)
    scope: Scope
    findings: list[FindingInput] = Field(default_factory=list, max_length=500)


class ScannerImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_name: str = Field(min_length=1, max_length=120)
    scope: Scope
    report: dict[str, Any]


class AgentFinding(BaseModel):
    id: str
    title: str
    cwe: str | None
    severity: Severity
    confidence: float
    source: str
    evidence: str
    file_path: str | None
    risk_score: float
    risk_level: Severity
    threat_mappings: list[str]
    recommendations: list[str]


class AIAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["ollama"]
    model: str = Field(max_length=120)
    summary: str = Field(max_length=3000)
    review_notes: list[str] = Field(default_factory=list, max_length=20)
    priority_actions: list[str] = Field(default_factory=list, max_length=20)


class AssessmentReport(BaseModel):
    assessment_id: str
    project_name: str
    status: Literal["completed"]
    scope_mode: str
    agents_executed: list[str]
    finding_count: int
    findings: list[AgentFinding]
    summary: dict[str, int]
    audit_events: list[dict[str, str]]
    ai_analysis: AIAnalysis | None = None


class SimulationEventInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(min_length=1, max_length=80)
    timestamp: str = Field(min_length=1, max_length=80)
    event_type: Literal[
        "auth_failure_burst",
        "suspicious_process_launch",
        "privilege_change",
        "sensitive_file_access",
        "large_outbound_transfer",
        "security_control_disabled",
    ]
    actor: str = Field(min_length=1, max_length=120)
    asset: str = Field(min_length=1, max_length=120)
    description: str = Field(min_length=1, max_length=2000)
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)


class SimulationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_name: str = Field(min_length=1, max_length=120)
    scenario_name: str = Field(min_length=1, max_length=120)
    scope: Scope
    events: list[SimulationEventInput] = Field(min_length=1, max_length=200)


class SimulationAlert(BaseModel):
    alert_id: str
    event_id: str
    timestamp: str
    stage: str
    technique_id: str
    title: str
    actor: str
    asset: str
    severity: Severity
    confidence: float
    risk_score: float
    risk_level: Severity
    evidence: str
    recommendations: list[str]


class SimulationReport(BaseModel):
    simulation_id: str
    project_name: str
    scenario_name: str
    status: Literal["completed"]
    simulated: Literal[True]
    event_count: int
    alert_count: int
    alerts: list[SimulationAlert]
    summary: dict[str, int]
    correlated_chains: list[dict[str, Any]]
    agents_executed: list[str]
    audit_events: list[dict[str, str]]
    ai_analysis: AIAnalysis | None = None
