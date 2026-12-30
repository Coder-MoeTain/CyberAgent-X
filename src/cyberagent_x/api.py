"""FastAPI application."""
from datetime import UTC, datetime
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query

from .agents import Orchestrator
from .config import get_settings
from .schemas import AssessmentReport, AssessmentRequest
from .storage import Store

app = FastAPI(
    title="CyberAgent-X API",
    version="0.2.0",
    description="Authorization-first defensive multi-agent security assessment API.",
)
settings = get_settings()
store = Store(settings.database_path)
orchestrator = Orchestrator()


@app.get("/health")
def health():
    return {"status": "ok", "service": "cyberagent-x", "version": "0.2.0"}


@app.post("/api/v1/assessments", response_model=AssessmentReport, status_code=201)
def create_assessment(request: AssessmentRequest):
    if not request.scope.authorized:
        raise HTTPException(status_code=403, detail="An explicitly authorized scope is required.")
    if len(request.findings) > settings.max_findings:
        raise HTTPException(status_code=413, detail="Finding limit exceeded.")

    assessment_id = str(uuid4())
    audit_events = [
        {"event": "assessment.accepted", "timestamp": datetime.now(UTC).isoformat()},
        {"event": "evidence.analysis.started", "timestamp": datetime.now(UTC).isoformat()},
    ]
    items, summary = orchestrator.execute(request.findings)
    audit_events.append(
        {"event": "assessment.completed", "timestamp": datetime.now(UTC).isoformat()}
    )
    report = AssessmentReport(
        assessment_id=assessment_id,
        project_name=request.project_name,
        status="completed",
        scope_mode=request.scope.mode,
        agents_executed=orchestrator.AGENTS,
        finding_count=len(items),
        findings=items,
        summary=summary,
        audit_events=audit_events,
    )
    store.save_report(assessment_id, request.project_name, report.model_dump())
    store.add_audit(assessment_id, "assessment.completed", {"finding_count": len(items)})
    return report


@app.get("/api/v1/assessments", response_model=list[AssessmentReport])
def list_assessments(limit: int = Query(default=20, ge=1, le=100)):
    return store.list_reports(limit)


@app.get("/api/v1/assessments/{assessment_id}", response_model=AssessmentReport)
def get_assessment(assessment_id: str):
    report = store.get_report(assessment_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    return report
