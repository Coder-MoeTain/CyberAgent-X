"""FastAPI application."""
import hashlib
import json
import sqlite3
from time import perf_counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

from .agents import Orchestrator
from .ai import AIAnalysisAgent
from .auth import Principal, read_access, write_access
from .cef import parse_cef_lines
from .config import get_settings
from .correlation import CorrelationEngine
from .detection import TelemetryDetectionEngine
from .parsers import ImportFormatError, parse_sarif, parse_semgrep, parse_zap
from .schemas import (
    AssessmentReport,
    AssessmentRequest,
    CEFImportRequest,
    EvidenceCreateRequest,
    EvidenceRecord,
    IncidentCreateRequest,
    IncidentRecord,
    IncidentStatus,
    IncidentUpdateRequest,
    ScannerImportRequest,
    SimulationReport,
    SimulationRequest,
    SyslogImportRequest,
    STIXImportRequest,
    ThreatIntelImportResponse,
    TelemetryAlert,
    TelemetryBatchRequest,
    TelemetryIngestResponse,
)
from .security import (
    redact_text,
    sanitize_findings,
    sanitize_simulation_events,
    sanitize_telemetry_events,
)
from .simulation import ScenarioSimulator
from .threat_intel import ThreatIndicator, match_telemetry_events, parse_stix_bundle
from .storage import Store
from .syslog import parse_syslog_lines

settings = get_settings()
principal_dependency = Depends(write_access)
incident_status_filter = Query(default=None)
incident_list_limit = Query(default=100, ge=1, le=500)
app = FastAPI(
    title="CyberAgent-X API",
    version="0.15.0",
    description="Authorization-first defensive multi-agent security operations API.",
    docs_url=None if settings.environment == "production" else "/docs",
    redoc_url=None if settings.environment == "production" else "/redoc",
    openapi_url=None if settings.environment == "production" else "/openapi.json",
)
store = Store(settings.database_path)
orchestrator = Orchestrator()
ai_agent = AIAnalysisAgent(settings)
simulator = ScenarioSimulator()
telemetry_detector = TelemetryDetectionEngine()
correlation_engine = CorrelationEngine()
DASHBOARD_FILE = Path(__file__).resolve().parent / "web" / "index.html"
HTTP_REQUESTS = Counter("cyberagent_http_requests_total", "HTTP requests handled", ["method", "route", "status"])
HTTP_LATENCY = Histogram("cyberagent_http_request_duration_seconds", "HTTP request duration", ["method", "route"])


@app.get("/", include_in_schema=False, dependencies=[Depends(read_access)])
def dashboard():
    if not DASHBOARD_FILE.is_file():
        raise HTTPException(status_code=404, detail="Dashboard assets are not installed.")
    return FileResponse(DASHBOARD_FILE)


@app.middleware("http")
async def observe_http_requests(request, call_next):
    started = perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        route = getattr(request.scope.get("route"), "path", "unmatched")
        HTTP_REQUESTS.labels(request.method, route, "500").inc()
        HTTP_LATENCY.labels(request.method, route).observe(perf_counter() - started)
        raise
    route = getattr(request.scope.get("route"), "path", "unmatched")
    if route != "/metrics":
        HTTP_REQUESTS.labels(request.method, route, str(response.status_code)).inc()
        HTTP_LATENCY.labels(request.method, route).observe(perf_counter() - started)
    return response


@app.get("/health/live")
def liveness():
    return {"status": "alive", "service": "cyberagent-x"}


@app.get("/health/ready")
def readiness():
    result = store.health_check()
    return JSONResponse(result, status_code=200 if result["ready"] else 503)


@app.get("/metrics", dependencies=[Depends(read_access)])
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/health")
def health():
    return {"status": "ok", "service": "cyberagent-x", "version": "0.15.0"}


def _run_assessment(request: AssessmentRequest) -> AssessmentReport:
    if not request.scope.authorized:
        raise HTTPException(status_code=403, detail="An explicitly authorized scope is required.")
    if len(request.findings) > settings.max_findings:
        raise HTTPException(status_code=413, detail="Finding limit exceeded.")
    assessment_id = str(uuid4())
    safe_findings, redaction_count = sanitize_findings(request.findings)
    audit_events = [
        {"event": "assessment.accepted", "timestamp": datetime.now(UTC).isoformat()},
        {"event": "evidence.analysis.started", "timestamp": datetime.now(UTC).isoformat()},
    ]
    if redaction_count:
        audit_events.append({"event": "evidence.secrets_redacted", "timestamp": datetime.now(UTC).isoformat(), "count": str(redaction_count)})
    items, summary = orchestrator.execute(safe_findings)
    ai_analysis = None
    if settings.ai_enabled:
        try:
            ai_analysis = ai_agent.analyze(items, summary)
            audit_events.append({"event": "ai.analysis.completed", "timestamp": datetime.now(UTC).isoformat()})
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            audit_events.append({"event": "ai.analysis.failed", "timestamp": datetime.now(UTC).isoformat()})
    audit_events.append({"event": "assessment.completed", "timestamp": datetime.now(UTC).isoformat()})
    report = AssessmentReport(
        assessment_id=assessment_id, project_name=request.project_name, status="completed",
        scope_mode=request.scope.mode,
        agents_executed=orchestrator.AGENTS + (["local_ai_analysis"] if ai_analysis else []),
        finding_count=len(items), findings=items, summary=summary,
        audit_events=audit_events, ai_analysis=ai_analysis,
    )
    store.save_report(assessment_id, request.project_name, report.model_dump())
    store.add_audit(assessment_id, "assessment.completed", {"finding_count": len(items)})
    return report


@app.post("/api/v1/assessments", response_model=AssessmentReport, status_code=201, dependencies=[Depends(write_access)])
def create_assessment(request: AssessmentRequest):
    return _run_assessment(request)


@app.post("/api/v1/imports/{report_format}", response_model=AssessmentReport, status_code=201, dependencies=[Depends(write_access)])
def import_scanner_report(report_format: Literal["semgrep", "sarif", "zap"], request: ScannerImportRequest):
    if not request.scope.authorized:
        raise HTTPException(status_code=403, detail="An explicitly authorized scope is required.")
    if len(json.dumps(request.report).encode("utf-8")) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Scanner report exceeds the 25 MiB limit.")
    parser = {"semgrep": parse_semgrep, "sarif": parse_sarif, "zap": parse_zap}[report_format]
    try:
        findings = parser(request.report)
    except (ImportFormatError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid scanner report: {exc}") from exc
    if len(findings) > settings.max_findings:
        raise HTTPException(status_code=413, detail="Finding limit exceeded.")
    return _run_assessment(AssessmentRequest(project_name=request.project_name, scope=request.scope, findings=findings))


@app.post("/api/v1/simulations", response_model=SimulationReport, status_code=201, dependencies=[Depends(write_access)])
def create_simulation(request: SimulationRequest):
    if not request.scope.authorized:
        raise HTTPException(status_code=403, detail="An explicitly authorized lab scope is required.")
    if request.scope.mode != "isolated_lab":
        raise HTTPException(status_code=422, detail="Synthetic simulations require scope.mode=isolated_lab.")
    safe_events, redaction_count = sanitize_simulation_events(request.events)
    alerts, chains, summary = simulator.run(safe_events)
    simulation_id = str(uuid4())
    audit_events = [
        {"event": "simulation.accepted", "timestamp": datetime.now(UTC).isoformat()},
        {"event": "synthetic.events.processed", "timestamp": datetime.now(UTC).isoformat()},
    ]
    if redaction_count:
        audit_events.append({"event": "simulation.secrets_redacted", "timestamp": datetime.now(UTC).isoformat(), "count": str(redaction_count)})
    ai_analysis = None
    if settings.ai_enabled:
        try:
            ai_analysis = ai_agent.analyze(alerts, summary)
            audit_events.append({"event": "ai.analysis.completed", "timestamp": datetime.now(UTC).isoformat()})
        except (httpx.HTTPError, ValueError, TypeError, KeyError):
            audit_events.append({"event": "ai.analysis.failed", "timestamp": datetime.now(UTC).isoformat()})
    agents = simulator.AGENTS + (["local_ai_analysis"] if ai_analysis else [])
    audit_events.append({"event": "simulation.completed", "timestamp": datetime.now(UTC).isoformat()})
    report = SimulationReport(
        simulation_id=simulation_id, project_name=request.project_name, scenario_name=request.scenario_name,
        status="completed", simulated=True, event_count=len(safe_events), alert_count=len(alerts),
        alerts=alerts, summary=summary, correlated_chains=chains, agents_executed=agents,
        audit_events=audit_events, ai_analysis=ai_analysis,
    )
    store.save_simulation(simulation_id, request.project_name, request.scenario_name, report.model_dump())
    return report


@app.get("/api/v1/simulations", response_model=list[SimulationReport], dependencies=[Depends(read_access)])
def list_simulations(limit: int = Query(default=20, ge=1, le=100)):
    return store.list_simulations(limit)


@app.get("/api/v1/simulations/{simulation_id}", response_model=SimulationReport, dependencies=[Depends(read_access)])
def get_simulation(simulation_id: str):
    report = store.get_simulation(simulation_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Simulation not found.")
    return report



@app.post(
    "/api/v1/telemetry/events",
    response_model=TelemetryIngestResponse,
    status_code=202,
    dependencies=[Depends(write_access)],
)
def ingest_telemetry(request: TelemetryBatchRequest):
    """Accept normalized events from an authorized collector or integration."""
    payload_size = len(json.dumps([item.model_dump(mode="json") for item in request.events]).encode("utf-8"))
    if payload_size > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Telemetry batch exceeds the 5 MiB limit.")
    safe_events, redaction_count = sanitize_telemetry_events(request.events)
    inserted, duplicates, accepted_ids = store.ingest_telemetry(
        [item.model_dump(mode="json") for item in safe_events]
    )
    accepted = [item for item in safe_events if item.event_id in set(accepted_ids)]
    recent = store.recent_telemetry_events(minutes=15)
    baseline_alerts = telemetry_detector.detect(accepted)
    baseline_alerts = [item for item in baseline_alerts if item.rule_id != "CX-AUTH-001"]
    correlated = correlation_engine.correlate(recent, set(accepted_ids))
    alert_payloads = [item.model_dump(mode="json") for item in baseline_alerts] + correlated
    store.save_telemetry_alerts(alert_payloads)
    alerts = baseline_alerts + [
        TelemetryAlert.model_validate({key: value for key, value in item.items() if key != "fingerprint"})
        for item in correlated
    ]
    if redaction_count:
        store.record_system_event("telemetry.secrets_redacted", {"count": redaction_count})
    return TelemetryIngestResponse(
        accepted_count=inserted,
        duplicate_count=duplicates,
        alert_count=len(alerts),
        alerts=alerts,
    )



@app.post(
    "/api/v1/telemetry/cef",
    response_model=TelemetryIngestResponse,
    status_code=202,
    dependencies=[Depends(write_access)],
)
def ingest_cef(request: CEFImportRequest):
    """Import CEF records from a trusted gateway or offline export."""
    try:
        events = parse_cef_lines(request.lines, request.source)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid CEF input: {exc}") from exc
    return ingest_telemetry(TelemetryBatchRequest(events=events))



@app.post(
    "/api/v1/telemetry/syslog",
    response_model=TelemetryIngestResponse,
    status_code=202,
    dependencies=[Depends(write_access)],
)
def ingest_syslog(request: SyslogImportRequest):
    """Import RFC 5424 / RFC 3164 lines from a trusted syslog relay."""
    try:
        events = parse_syslog_lines(request.lines, request.source)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid syslog input: {exc}") from exc
    return ingest_telemetry(TelemetryBatchRequest(events=events))


@app.post(
    "/api/v1/telemetry/windows-events",
    response_model=TelemetryIngestResponse,
    status_code=202,
    dependencies=[Depends(write_access)],
)
def ingest_windows_events(request: TelemetryBatchRequest):
    """Accept normalized Windows Event Log records from a trusted collector."""
    return ingest_telemetry(request)



@app.post(
    "/api/v1/incidents",
    response_model=IncidentRecord,
    status_code=201,
)
def create_incident(request: IncidentCreateRequest, principal: Principal | None = principal_dependency):
    if not store.alert_exists(request.alert_id):
        raise HTTPException(status_code=404, detail="Source alert not found.")
    now = datetime.now(UTC).isoformat()
    incident = {
        "incident_id": str(uuid4()),
        "alert_id": request.alert_id,
        "title": request.title,
        "severity": request.severity,
        "description": request.description,
        "assignee": request.assignee,
        "created_at": now,
    }
    try:
        return store.create_incident(incident, principal.subject if principal else "local-operator")
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="An incident already exists for this alert.") from exc


@app.get("/api/v1/incidents", response_model=list[IncidentRecord], dependencies=[Depends(read_access)])
def list_incidents(status_filter: IncidentStatus | None = incident_status_filter, limit: int = incident_list_limit):
    return store.list_incidents(status_filter, limit)


@app.get("/api/v1/incidents/{incident_id}", response_model=IncidentRecord, dependencies=[Depends(read_access)])
def get_incident(incident_id: str):
    incident = store.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return incident


@app.patch("/api/v1/incidents/{incident_id}", response_model=IncidentRecord)
def update_incident(incident_id: str, request: IncidentUpdateRequest, principal: Principal | None = principal_dependency):
    current = store.get_incident(incident_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    changes = request.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=422, detail="At least one update field is required.")
    transitions = {
        "open": {"triaged", "in_progress", "closed"},
        "triaged": {"in_progress", "closed"},
        "in_progress": {"contained", "resolved", "closed"},
        "contained": {"in_progress", "resolved", "closed"},
        "resolved": {"closed", "in_progress"},
        "closed": set(),
    }
    if (
        "status" in changes
        and changes["status"] != current["status"]
        and changes["status"] not in transitions[current["status"]]
    ):
        raise HTTPException(status_code=409, detail="Invalid incident status transition.")
    if changes.get("status") == "resolved" and not changes.get("resolution") and not current.get("resolution"):
        raise HTTPException(status_code=422, detail="A resolution summary is required.")
    result = store.update_incident(
        incident_id, changes, principal.role if principal else "local-operator"
    )
    return result


@app.post("/api/v1/incidents/{incident_id}/evidence", response_model=EvidenceRecord, status_code=201)
def add_incident_evidence(
    incident_id: str,
    request: EvidenceCreateRequest,
    principal: Principal | None = principal_dependency,
):
    if store.get_incident(incident_id) is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    safe_content, _ = redact_text(request.content)
    now = datetime.now(UTC).isoformat()
    evidence = {
        "evidence_id": str(uuid4()),
        "incident_id": incident_id,
        "evidence_type": request.evidence_type,
        "source": request.source,
        "content_sha256": hashlib.sha256(safe_content.encode("utf-8")).hexdigest(),
        "content": safe_content,
        "collected_at": request.collected_at or now,
        "created_at": now,
    }
    return store.add_incident_evidence(evidence, principal.role if principal else "local-operator")


@app.get("/api/v1/incidents/{incident_id}/evidence", response_model=list[EvidenceRecord], dependencies=[Depends(read_access)])
def list_incident_evidence(incident_id: str):
    if store.get_incident(incident_id) is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return store.list_incident_evidence(incident_id)


@app.get("/api/v1/incidents/{incident_id}/activity", dependencies=[Depends(read_access)])
def list_incident_activity(incident_id: str):
    if store.get_incident(incident_id) is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return store.list_incident_activity(incident_id)



@app.post(
    "/api/v1/intel/stix",
    response_model=ThreatIntelImportResponse,
    status_code=202,
    dependencies=[Depends(write_access)],
)
def import_stix_intelligence(request: STIXImportRequest):
    """Import a bounded STIX 2.1 bundle with supported IOC patterns and ATT&CK links."""
    try:
        parsed = parse_stix_bundle(request.bundle)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid STIX bundle: {exc}") from exc
    indicators = []
    for item in parsed:
        payload = item.model_dump()
        payload["indicator_id"] = str(uuid4())
        indicators.append(payload)
    inserted = store.save_threat_indicators(indicators)
    return ThreatIntelImportResponse(
        imported_count=inserted,
        skipped_count=max(0, len(request.bundle.get("objects", [])) - len(indicators)),
    )


@app.get("/api/v1/intel/indicators", dependencies=[Depends(read_access)])
def list_threat_indicators(limit: int = Query(default=500, ge=1, le=2000)):
    return store.list_threat_indicators(limit)


@app.post("/api/v1/intel/match", dependencies=[Depends(write_access)])
def match_threat_intelligence(minutes: int = Query(default=15, ge=1, le=1440)):
    events = store.recent_telemetry_events(minutes=minutes)
    indicators = store.list_threat_indicators()
    matches = match_telemetry_events(events, indicators)
    store.save_threat_matches(matches)
    return {"evaluated_events": len(events), "indicators": len(indicators),
            "new_matches": store.list_threat_matches(500)}


@app.get("/api/v1/intel/matches", dependencies=[Depends(read_access)])
def list_threat_matches(limit: int = Query(default=100, ge=1, le=500)):
    return store.list_threat_matches(limit)


@app.get("/api/v1/telemetry/events", dependencies=[Depends(read_access)])
def list_telemetry_events(limit: int = Query(default=100, ge=1, le=500)):
    return store.list_telemetry_events(limit)


@app.get("/api/v1/telemetry/alerts", dependencies=[Depends(read_access)])
def list_telemetry_alerts(limit: int = Query(default=100, ge=1, le=500)):
    return store.list_telemetry_alerts(limit)


@app.get("/api/v1/assessments", response_model=list[AssessmentReport], dependencies=[Depends(read_access)])
def list_assessments(limit: int = Query(default=20, ge=1, le=100)):
    return store.list_reports(limit)


@app.get("/api/v1/assessments/{assessment_id}/export", dependencies=[Depends(read_access)])
def export_assessment(assessment_id: str):
    report = store.get_report(assessment_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    return JSONResponse(content=report, headers={"Content-Disposition": f'attachment; filename="cyberagent-{assessment_id}.json"'})


@app.get("/api/v1/assessments/{assessment_id}", response_model=AssessmentReport, dependencies=[Depends(read_access)])
def get_assessment(assessment_id: str):
    report = store.get_report(assessment_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    return report
