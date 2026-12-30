"""Validated API and agent data contracts."""
from datetime import datetime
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


class TelemetryEventInput(BaseModel):
    """Normalized defensive telemetry event; raw payloads must be sanitized upstream."""
    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(min_length=1, max_length=120)
    timestamp: str = Field(min_length=1, max_length=80)
    source: str = Field(min_length=1, max_length=120)
    event_type: Literal[
        "authentication_failure",
        "malware_detected",
        "privilege_escalation",
        "suspicious_process",
        "network_connection",
        "data_transfer",
        "security_control_disabled",
        "file_integrity_change",
        "dns_query",
        "process_execution",
        "account_created",
    ]
    severity: Severity = "info"
    host: str = Field(min_length=1, max_length=255)
    actor: str | None = Field(default=None, max_length=120)
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    message: str = Field(min_length=1, max_length=4000)
    attributes: dict[str, str] = Field(default_factory=dict, max_length=20)

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError as exc:
            raise ValueError("timestamp must be ISO-8601") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("timestamp must include a timezone offset")
        return value

    @field_validator("attributes")
    @classmethod
    def bound_attributes(cls, value: dict[str, str]) -> dict[str, str]:
        if any(len(key) > 80 or len(item) > 500 for key, item in value.items()):
            raise ValueError("attribute keys or values exceed the allowed length")
        return value


class TelemetryBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[TelemetryEventInput] = Field(min_length=1, max_length=500)

    @field_validator("events")
    @classmethod
    def require_unique_event_ids(cls, value: list[TelemetryEventInput]) -> list[TelemetryEventInput]:
        ids = [event.event_id for event in value]
        if len(ids) != len(set(ids)):
            raise ValueError("event_id values must be unique within a batch")
        return value


class TelemetryAlert(BaseModel):
    alert_id: str
    rule_id: str
    title: str
    severity: Severity
    host: str
    actor: str | None
    event_count: int
    first_seen: str
    last_seen: str
    evidence_event_ids: list[str]
    recommendations: list[str]


class TelemetryIngestResponse(BaseModel):
    accepted_count: int
    duplicate_count: int
    alert_count: int
    alerts: list[TelemetryAlert]


class CEFImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str = Field(min_length=1, max_length=120)
    lines: list[str] = Field(min_length=1, max_length=500)

    @field_validator("lines")
    @classmethod
    def validate_cef_lines(cls, value: list[str]) -> list[str]:
        if any(not line.strip() or len(line) > 8192 for line in value):
            raise ValueError("CEF lines must be non-empty and no longer than 8192 characters")
        return value


class SyslogImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str = Field(min_length=1, max_length=120)
    lines: list[str] = Field(min_length=1, max_length=500)

    @field_validator("lines")
    @classmethod
    def validate_syslog_lines(cls, value: list[str]) -> list[str]:
        if any(not line.strip() or len(line) > 8192 for line in value):
            raise ValueError("syslog lines must be non-empty and no longer than 8192 characters")
        return value


IncidentStatus = Literal["open", "triaged", "in_progress", "contained", "resolved", "closed"]


class IncidentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=240)
    severity: Severity
    description: str = Field(min_length=1, max_length=4000)
    assignee: str | None = Field(default=None, max_length=120)


class IncidentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: IncidentStatus | None = None
    assignee: str | None = Field(default=None, max_length=120)
    resolution: str | None = Field(default=None, max_length=4000)


class EvidenceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_type: Literal["text", "json", "log", "reference"]
    source: str = Field(min_length=1, max_length=240)
    content: str = Field(min_length=1, max_length=100000)
    collected_at: str | None = Field(default=None, max_length=80)


class IncidentRecord(BaseModel):
    incident_id: str
    alert_id: str
    title: str
    severity: Severity
    description: str
    status: IncidentStatus
    assignee: str | None
    resolution: str | None
    created_at: str
    updated_at: str


class EvidenceRecord(BaseModel):
    evidence_id: str
    incident_id: str
    evidence_type: str
    source: str
    content_sha256: str
    content: str
    collected_at: str
    created_at: str


class STIXImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bundle: dict[str, Any]


class ThreatIntelMatch(BaseModel):
    match_id: str
    indicator_id: str
    indicator_type: str
    indicator_value: str
    event_id: str
    host: str
    severity: Severity
    attack_ids: list[str]
    matched_at: str


class ThreatIntelImportResponse(BaseModel):
    imported_count: int
    skipped_count: int
