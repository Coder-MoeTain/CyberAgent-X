# Roadmap and acceptance gates

## M1 — Foundation
- [x] FastAPI API, schemas, settings, SQLite persistence
- [x] Explicit authorization gate and bounded inputs
- [x] CI lint and regression checks
- [x] Python 3.11/3.12 test matrix
- [x] Wheel build and packaged dashboard verification
- [x] Docker image build
- [x] 28 automated tests passed on commit d9a4092a (Python 3.11/3.12)
- [x] CLI scanner-import and synthetic-simulation smoke tests passed on d9a4092a
- [x] Wheel build, packaged dashboard verification, and Docker build passed on d9a4092a

## M2 — Functional assessment agents and scanner imports
- [x] Intake, threat-context, risk, response, and reporting agents
- [x] Semgrep JSON importer
- [x] CodeQL SARIF importer
- [x] OWASP ZAP JSON importer
- [x] CLI and API scanner report ingestion
- [x] Assessment history and JSON export
- [x] Best-effort credential redaction before persistence
- [x] Optional loopback-only Ollama narrative analysis

## M3 — Multi-agent workflow
- [x] Sequential deterministic orchestration
- [x] Agent contracts and audit events
- [x] AI output schema validation and non-fatal fallback
- [ ] Typed inter-agent messages and per-agent execution state
- [ ] Retry/idempotency policy and labeled evaluation dataset
- [ ] Precision/recall measurement against human-reviewed labels

## M4 — Controlled lab simulation
- [x] Isolated-lab authorization gate
- [x] Data-only synthetic lifecycle scenario runner
- [x] Detection labels and actor/asset stage correlation
- [x] API, CLI, dashboard, and sample scenario
- [x] Simulation tests and persisted reports
- [ ] Passive HTTP/telemetry evidence correlation with real scanner fixtures
- [ ] Add a local intentionally vulnerable demo fixture and reproducible defensive validation

## M5 — Production-oriented release candidate
- [ ] Authentication and RBAC
- [ ] Database migrations, backup/restore tests, and retention policy
- [ ] More comprehensive secret scanning and structured logging
- [ ] Container vulnerability scan and SBOM
- [ ] Security review, load testing, and reproducible release evidence
- [ ] Versioned public release

A milestone is complete only when implementation, automated tests, documentation, and CI evidence agree. Untested items remain unchecked. This project is currently a local research/lab MVP, not a production SOC platform.
