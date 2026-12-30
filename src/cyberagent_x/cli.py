"""Command-line interface for importing local scanner reports."""
import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx

from .agents import Orchestrator
from .ai import AIAnalysisAgent
from .config import get_settings
from .parsers import ImportFormatError, load_findings
from .schemas import AssessmentReport, SimulationReport, SimulationRequest
from .security import sanitize_findings, sanitize_simulation_events
from .simulation import ScenarioSimulator
from .storage import Store


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyberagent-x",
        description="Analyze locally exported Semgrep, CodeQL SARIF, or ZAP JSON reports.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    ingest = sub.add_parser("ingest", help="Import and analyze a local scanner report")
    ingest.add_argument("--project", required=True)
    ingest.add_argument("--format", choices=("semgrep", "sarif", "zap"), required=True)
    ingest.add_argument("--input", required=True, type=Path)
    ingest.add_argument("--output", type=Path, default=Path("cyberagent-report.json"))
    ingest.add_argument("--database", type=Path, default=Path("cyberagent_x.db"))
    ingest.add_argument("--authorized", action="store_true",
                        help="Confirm that this local project/lab is authorized for assessment")
    ingest.add_argument("--scope-mode", choices=("source_only", "evidence_only", "isolated_lab"),
                        default="evidence_only")
    simulate = sub.add_parser("simulate", help="Run a data-only synthetic lab scenario")
    simulate.add_argument("--input", required=True, type=Path)
    simulate.add_argument("--output", type=Path, default=Path("cyberagent-simulation.json"))
    simulate.add_argument("--database", type=Path, default=Path("cyberagent_x.db"))
    simulate.add_argument("--authorized", action="store_true",
                          help="Confirm this is an authorized synthetic lab exercise")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.authorized:
        print("Refusing assessment: pass --authorized only for a project/lab you own or are permitted to assess.", file=sys.stderr)
        return 2
    try:
        if args.command == "simulate":
            if not args.input.is_file():
                raise ImportFormatError(f"Scenario file does not exist: {args.input}")
            if args.input.stat().st_size > 2 * 1024 * 1024:
                raise ImportFormatError("Scenario file exceeds the 2 MiB limit.")
            try:
                scenario = SimulationRequest.model_validate(
                    json.loads(args.input.read_text(encoding="utf-8"))
                )
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                raise ImportFormatError(f"Invalid simulation scenario: {exc}") from exc
            if not scenario.scope.authorized or scenario.scope.mode != "isolated_lab":
                raise ImportFormatError("Simulation requires an authorized isolated_lab scope.")
            safe_events, redaction_count = sanitize_simulation_events(scenario.events)
            alerts, chains, summary = ScenarioSimulator().run(safe_events)
            settings = get_settings()
            ai_analysis = None
            events = [
                {"event": "simulation.accepted", "timestamp": datetime.now(UTC).isoformat()},
                {"event": "synthetic.events.processed", "timestamp": datetime.now(UTC).isoformat()},
            ]
            if redaction_count:
                events.append({
                    "event": "simulation.secrets_redacted",
                    "timestamp": datetime.now(UTC).isoformat(),
                    "count": str(redaction_count),
                })
            if settings.ai_enabled:
                try:
                    ai_analysis = AIAnalysisAgent(settings).analyze(alerts, summary)
                    events.append({
                        "event": "ai.analysis.completed" if ai_analysis else "ai.analysis.skipped",
                        "timestamp": datetime.now(UTC).isoformat(),
                    })
                except (httpx.HTTPError, ValueError, TypeError, KeyError):
                    events.append({
                        "event": "ai.analysis.failed",
                        "timestamp": datetime.now(UTC).isoformat(),
                    })
            events.append({"event": "simulation.completed", "timestamp": datetime.now(UTC).isoformat()})
            simulation_id = str(uuid4())
            report = SimulationReport(
                simulation_id=simulation_id,
                project_name=scenario.project_name,
                scenario_name=scenario.scenario_name,
                status="completed",
                simulated=True,
                event_count=len(safe_events),
                alert_count=len(alerts),
                alerts=alerts,
                summary=summary,
                correlated_chains=chains,
                agents_executed=ScenarioSimulator.AGENTS + (["local_ai_analysis"] if ai_analysis else []),
                audit_events=events,
                ai_analysis=ai_analysis,
            )
            payload = report.model_dump(mode="json")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            store = Store(str(args.database))
            store.save_simulation(simulation_id, scenario.project_name, scenario.scenario_name, payload)
            store.close()
            print(json.dumps({
                "simulation_id": simulation_id,
                "events": len(safe_events),
                "alerts": len(alerts),
                "correlated_chains": len(chains),
                "report": str(args.output),
            }, indent=2))
            return 0

        findings = load_findings(args.input, args.format)
        if len(findings) > 500:
            raise ImportFormatError("Report contains more than 500 findings; split the report before importing.")
        findings, redaction_count = sanitize_findings(findings)
        orchestrator = Orchestrator()
        settings = get_settings()
        items, summary = orchestrator.execute(findings)
        assessment_id = str(uuid4())
        events = [
            {"event": "assessment.accepted", "timestamp": datetime.now(UTC).isoformat()},
            {"event": "local_report.imported", "timestamp": datetime.now(UTC).isoformat()},
        ]
        if redaction_count:
            events.append({
                "event": "evidence.secrets_redacted",
                "timestamp": datetime.now(UTC).isoformat(),
                "count": str(redaction_count),
            })
        ai_analysis = None
        if settings.ai_enabled:
            try:
                ai_analysis = AIAnalysisAgent(settings).analyze(items, summary)
                events.append({
                    "event": "ai.analysis.completed" if ai_analysis else "ai.analysis.skipped",
                    "timestamp": datetime.now(UTC).isoformat(),
                })
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                events.append({
                    "event": "ai.analysis.failed",
                    "timestamp": datetime.now(UTC).isoformat(),
                })
        events.append({
            "event": "assessment.completed",
            "timestamp": datetime.now(UTC).isoformat(),
        })
        report = AssessmentReport(
            assessment_id=assessment_id,
            project_name=args.project,
            status="completed",
            scope_mode=args.scope_mode,
            agents_executed=orchestrator.AGENTS + (["local_ai_analysis"] if ai_analysis else []),
            finding_count=len(items),
            findings=items,
            summary=summary,
            audit_events=events,
            ai_analysis=ai_analysis,
        )
        payload = report.model_dump(mode="json")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        store = Store(str(args.database))
        store.save_report(assessment_id, args.project, payload)
        store.add_audit(assessment_id, "assessment.completed", {"finding_count": len(items)})
        store.close()
        print(json.dumps({
            "assessment_id": assessment_id,
            "findings": len(items),
            "summary": summary,
            "report": str(args.output),
            "database": str(args.database),
        }, indent=2))
        return 0
    except (ImportFormatError, OSError, ValueError) as exc:
        print(f"Assessment failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
