# CyberAgent-X
Autonomous Multi-Agent Cybersecurity Research Platform

CyberAgent-X is an authorization-first defensive assessment platform. It imports **locally exported** Semgrep JSON, CodeQL SARIF, and OWASP ZAP JSON evidence, normalizes findings, maps selected CWE identifiers to contextual threat references, calculates transparent risk scores, and generates remediation reports.

## Safety boundary
The application does not exploit targets, execute imported code, generate malware, steal credentials, evade detection, persist on systems, exfiltrate data, or scan arbitrary networks. Scanner execution is performed separately by the operator in an authorized environment; CyberAgent-X imports the resulting report files. ZAP reports should come from passive or explicitly authorized isolated-lab assessments.

## Features in v0.2.0
- FastAPI API: health, create assessment, list assessments, retrieve assessment
- Deterministic multi-agent pipeline: intake, threat mapping, risk, response, reporting
- Local scanner report import: Semgrep JSON, CodeQL SARIF, OWASP ZAP JSON
- CLI for repeatable report ingestion and JSON export
- SQLite persistence and audit events
- Input validation, bounded report size, path traversal rejection
- Pytest suite and GitHub Actions matrix for Python 3.11/3.12

## Quick start
Requires Python 3.11+.

```bash
git clone https://github.com/Coder-MoeTain/CyberAgent-X.git
cd CyberAgent-X
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Start API:
```bash
uvicorn cyberagent_x.api:app --reload
```
Open http://127.0.0.1:8000/docs.

## Import scanner output
Run the scanner separately against your authorized codebase and export its JSON/SARIF output. Then import the file:

```bash
cyberagent-x ingest --project my-app --format semgrep --input semgrep.json --authorized
cyberagent-x ingest --project my-app --format sarif --input codeql.sarif --output reports/codeql.json --authorized
cyberagent-x ingest --project my-lab --format zap --input zap.json --scope-mode evidence_only --authorized
```

Supported formats:
- **Semgrep:** JSON output containing `results`
- **CodeQL:** SARIF 2.x output containing `runs` and `results`
- **OWASP ZAP:** JSON report containing `site[].alerts[].instances[]`

The CLI creates a JSON report and stores the assessment in SQLite. It never starts a scanner or sends traffic to a target.

## API
- `GET /health`
- `POST /api/v1/assessments`
- `GET /api/v1/assessments?limit=20`
- `GET /api/v1/assessments/{assessment_id}`

Example:
```bash
curl -X POST http://127.0.0.1:8000/api/v1/assessments \
  -H 'Content-Type: application/json' \
  -d '{"project_name":"demo","scope":{"mode":"evidence_only","authorized":true},"findings":[]}'
```

## Verification
```bash
ruff check .
pytest
```
GitHub Actions runs the same checks on Python 3.11 and 3.12. Check the Actions tab for the authoritative CI result.

## Architecture and operations
- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap and acceptance gates](docs/ROADMAP.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Development guide](docs/DEVELOPMENT.md)
- [Agent contracts](docs/AGENT_CONTRACTS.md)
- [Scanner import guide](docs/SCANNER_IMPORTS.md)

This is a research and lab platform, not a production SOC product. Production use requires authentication, RBAC, secrets redaction, migrations, monitoring, retention controls, and a security review.
