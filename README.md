# CyberAgent-X
Autonomous Multi-Agent Cybersecurity Research Platform

CyberAgent-X is a defensive, authorization-first platform for controlled security assessment. It coordinates agents that inspect supplied source code and structured evidence, correlate findings, prioritize risk, and produce auditable reports.

> **Safety boundary:** This project does not implement exploitation, credential theft, persistence, evasion, malware execution, internet-wide scanning, or autonomous actions against third-party systems. Inputs are local source/evidence files and explicitly configured lab assets. Any active validation must be separately implemented behind an allowlisted lab adapter, explicit operator approval, strict request budgets, and a stop control.

## Current implementation
- FastAPI service with health and assessment endpoints
- Deterministic multi-agent pipeline: intake, static finding normalization, threat mapping, risk scoring, defensive recommendations, report
- Input validation and local-only source ingestion
- SQLite persistence for assessment records
- Audit events and stable JSON responses
- Pytest coverage and GitHub Actions CI
- Docker and local development instructions

## Quick start
Requires Python 3.11+.

```bash
python -m venv .venv
# macOS/Linux
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
uvicorn cyberagent_x.api:app --reload
```

Open http://127.0.0.1:8000/docs and call `POST /api/v1/assessments`.

Run tests:
```bash
pytest
```

Run lint:
```bash
ruff check .
```

## API example
```bash
curl -X POST http://127.0.0.1:8000/api/v1/assessments \
  -H 'Content-Type: application/json' \
  -d '{"project_name":"demo-lab","scope":{"mode":"source_only","authorized":true},"findings":[{"id":"F-001","title":"Potential SQL injection","cwe":"CWE-89","severity":"high","confidence":0.91,"source":"semgrep","evidence":"Parameterized query is not used in a local fixture."}]}'
```

## Architecture
```text
Operator
  | (authorized scope + supplied evidence)
  v
FastAPI + Orchestrator
  |-- Intake Agent: validate scope and evidence
  |-- Analysis Agent: normalize supplied static findings
  |-- Threat Intel Agent: map supported CWE / ATT&CK references
  |-- Risk Agent: reproducible risk score
  |-- Response Agent: defensive remediation guidance
  |-- Reporting Agent: evidence-backed JSON report
  v
SQLite + Audit Log + API
```

Agents are deterministic in this initial release. LLM integration is intentionally not enabled until prompt-injection boundaries, data handling, evaluation sets, and provider configuration are designed and tested.

## Milestones and gates
| Milestone | Deliverable | Exit gate |
|---|---|---|
| M1 Foundation | API, config, persistence, CI | Unit tests + API smoke tests pass |
| M2 First agent | Intake and finding normalization | Valid/invalid inputs tested |
| M3 Multi-agent | Threat, risk, response, report agents | End-to-end assessment test passes |
| M4 Lab validation | Evidence-only lab fixtures and optional isolated adapter design | Safety tests and reproducible evidence |
| M5 Release candidate | Docs, container, CI, auditability | Full suite, lint, clean install |

A milestone is **not complete** until its exit gate has been executed and recorded. This repository's first commit is a working foundation, not a claim that all five milestones are finished.

## Project layout
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ROADMAP.md](docs/ROADMAP.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## License
Apache-2.0. See [LICENSE](LICENSE).
