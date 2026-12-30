# CyberAgent-X
Autonomous Multi-Agent Cybersecurity Research Platform

CyberAgent-X is an authorization-first defensive assessment platform. It imports locally exported Semgrep JSON, CodeQL SARIF, and OWASP ZAP JSON evidence, normalizes findings, applies deterministic risk triage, provides defensive recommendations, persists audit records, and displays results in a lightweight local dashboard.

## Safety boundary
The application does not exploit targets, execute imported code, generate malware, steal credentials, evade detection, persist on systems, exfiltrate data, or scan arbitrary networks. Scanner execution is performed separately by the operator in an authorized environment; CyberAgent-X imports resulting report files. ZAP reports should come from passive or explicitly authorized isolated-lab assessments.

## Features in v0.16.0
- Local dashboard for scanner report import and assessment review
- FastAPI API: health, create/import/list/retrieve/export assessments
- Optional local Ollama AI analysis for defensive summaries
- Data-only synthetic attack-lifecycle simulation with detection and event correlation
- Deterministic multi-agent pipeline: intake, threat context, risk, response, reporting
- Semgrep JSON, CodeQL SARIF, and OWASP ZAP JSON import adapters
- CLI for repeatable report ingestion and JSON export
- SQLite persistence and audit events
- Input validation, bounded import size, path traversal rejection, and best-effort common-secret redaction
- Optional development-mode API access and production fail-closed bearer-token RBAC (admin / analyst / viewer)
- Production mode disables public OpenAPI and ReDoc endpoints
- SQLite WAL/full-synchronous persistence, schema version metadata, and independent system audit events
- Authenticated normalized telemetry ingestion API with event de-duplication and deterministic detection alerts
- CEF (Common Event Format) offline/gateway import adapter
- RFC 5424 / RFC 3164 syslog import and TLS TCP relay collector
- Windows Event Log HTTPS forwarder and normalized event API
- Persistent 15-minute cross-batch correlation for authentication bursts, identity escalation chains, and malware/control-disable combinations
- Alert fingerprint de-duplication across repeated correlation evaluations
- Incident case management with controlled status transitions, assignment, resolution, evidence SHA-256, and activity history
- Bounded STIX 2.1 indicator import, IOC matching, and MITRE ATT&CK relationship extraction
- SOC operations dashboard with alert queue, incident case workflow, evidence attachment, and threat-intelligence matching
- Configurable OIDC SSO with JWT/JWKS verification, issuer/audience checks, MFA authentication-method enforcement, and six fine-grained roles
- Prometheus request metrics, liveness/readiness probes, database health checks, and hardened read-only container runtime
- Bounded read-only load probe, deployment security smoke checks, dependency audit, CycloneDX SBOM, and Trivy container scan in CI
- Telemetry secret redaction and retention across assessments, simulations, events, and alerts
- Online database backup, integrity verification, restore with pre-restore safety backup, and explicit retention CLI
- Pytest suite and GitHub Actions matrix for Python 3.11/3.12

## Quick start
Requires Python 3.11+.

```bash
git clone https://github.com/Coder-MoeTain/CyberAgent-X.git
cd CyberAgent-X
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn cyberagent_x.api:app --reload
```
Open http://127.0.0.1:8000 for the dashboard or http://127.0.0.1:8000/docs for API docs.

## Production authentication

Production mode refuses to start unless authentication is enabled and unique admin, analyst, and viewer tokens (each at least 32 characters) are configured. Generate tokens with `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Set `CYBERAGENT_ENVIRONMENT=production`, `CYBERAGENT_AUTH_ENABLED=true`, and `CYBERAGENT_API_TOKENS=admin=...;analyst=...;viewer=...` through a protected secret manager or environment file. Send `Authorization: Bearer TOKEN` with API requests. The dashboard accepts a token for the current page session only and does not persist it. See [deployment and operations](docs/DEPLOYMENT.md). Static role tokens are an initial RBAC control, not enterprise SSO/MFA.

## Run with Docker Compose

```bash
docker compose up --build -d
```
Open http://127.0.0.1:8000. The service is published on loopback only. See [deployment notes](docs/DEPLOYMENT.md).

## Security assessment and release gates

Run the read-only load probe and security smoke checks from `scripts/`. CI performs dependency vulnerability auditing, SBOM generation, and HIGH/CRITICAL container image scanning. See [Production SOC release readiness](docs/PRODUCTION_READINESS.md) for the external acceptance evidence required before deployment. The current service is not approved for production SOC deployment until those gates are completed.

## Monitoring and deployment topology

`/health/live` reports process liveness, `/health/ready` checks database integrity, and authenticated `/metrics` exports Prometheus request counters and latency histograms. The Docker image and Compose service use readiness health checks and a read-only, non-root, capability-dropped container.

The current persistence backend is SQLite and the Compose profile is a single-node deployment. Do not scale this service to multiple replicas sharing a SQLite file. See [HA architecture](docs/HA_ARCHITECTURE.md) for the required distributed deployment design and the implementation gaps.

## Enterprise identity and RBAC

Production can use either operator-managed static bearer tokens or an OIDC provider. OIDC requires HTTPS JWKS, issuer and audience validation, a role claim containing one of `admin`, `soc_manager`, `analyst`, `responder`, `auditor`, or `viewer`, and an MFA proof in the token's `amr` claim (`mfa`, `otp`, `hwk`, `sms`, or `webauthn`). The identity provider must enforce MFA and issue trustworthy claims. CyberAgent-X does not enroll authenticators or replace the IdP's MFA ceremony.

Set `CYBERAGENT_OIDC_ENABLED=true`, `CYBERAGENT_OIDC_ISSUER`, `CYBERAGENT_OIDC_AUDIENCE`, and `CYBERAGENT_OIDC_JWKS_URL` in a protected deployment environment. Keep `CYBERAGENT_AUTH_ENABLED=true`. See [deployment guide](docs/DEPLOYMENT.md) for role mapping and provider requirements.

## SOC operations dashboard

The dashboard provides a live alert queue, incident creation from an alert, incident status workflow, evidence attachment, and a recent telemetry IOC matching action. It uses the existing authenticated API and keeps bearer tokens in page memory only. Analyst-facing dashboard workflows are a first iteration; per-user identity, field-level authorization, WebSocket push updates, and evidence viewer/download controls remain future improvements.

## Threat intelligence and MITRE ATT&CK

Import a STIX 2.1 bundle using `POST /api/v1/intel/stix`. The parser currently supports IPv4, domain, and SHA-256 file indicators and extracts MITRE ATT&CK technique IDs from STIX `indicates` relationships. Query imported indicators with `GET /api/v1/intel/indicators`, match recent telemetry using `POST /api/v1/intel/match`, and review matches at `GET /api/v1/intel/matches`. This is an import/matching adapter, not a live TAXII feed client or an authoritative threat verdict. Validate feed provenance, expiry, confidence, and false-positive impact before operational use.

## Incident and evidence workflow

Create an incident from an existing alert with `POST /api/v1/incidents`, then use `GET /api/v1/incidents`, `GET /api/v1/incidents/{id}`, and `PATCH /api/v1/incidents/{id}` for case workflow and assignment. Status transitions are validated; resolution requires a resolution summary. Attach bounded text/JSON/log/reference evidence with `POST /api/v1/incidents/{id}/evidence`; common secrets are redacted and SHA-256 is recorded for integrity verification. Read the activity timeline at `GET /api/v1/incidents/{id}/activity`. Evidence content is stored in the application database; production deployments must encrypt database volumes/backups and apply access/retention policies.

## Cross-batch correlation

The correlation engine evaluates persisted events over a 15-minute ingestion window. It detects authentication failure bursts across separate batches, account creation followed by privilege escalation, and malware activity combined with disabled security controls. Alert fingerprints prevent duplicate persistence for the same rule/host/actor/hour. Thresholds and time windows are starter defaults and require tuning against labeled production-like data.

## Syslog and Windows collectors

The API accepts RFC 5424 / RFC 3164 syslog through `POST /api/v1/telemetry/syslog` and normalized Windows Event Log batches through `POST /api/v1/telemetry/windows-events`. A TLS TCP relay is available at `collectors/syslog_tls_relay.py`; it requires a TLS certificate/key and forwards to an HTTPS API. Example:

```bash
python collectors/syslog_tls_relay.py --listen 10.0.0.10 --port 6514 --cert /etc/cyberagent/syslog.crt --key /etc/cyberagent/syslog.key --api-url https://soc.example --api-token "$CYBERAGENT_COLLECTOR_TOKEN"
```

On Windows, run `collectors/windows-eventlog-forwarder.ps1` from an approved endpoint with an analyst/collector token and HTTPS API URL. Use a dedicated least-privilege service identity, protected secret storage, and controlled task scheduling. The script collects bounded recent System/Application events (Security channel is opt-in) and relies on stable event IDs for de-duplication. Review channel permissions and local privacy policy before enabling Security log collection.

## Normalized telemetry ingestion

CEF records can be imported through `POST /api/v1/telemetry/cef` using a trusted gateway or offline export. The adapter normalizes common CEF fields and routes records through the same validation, redaction, de-duplication, persistence, and detection pipeline. It does not open a syslog listener.

Authorized collectors and integrations can submit up to 500 normalized events per request to `POST /api/v1/telemetry/events`. Read-only users can query `GET /api/v1/telemetry/events` and `GET /api/v1/telemetry/alerts`. Duplicate event IDs are ignored. The starter rules detect repeated authentication failures, malware detections, privilege changes, disabled security controls, suspicious processes, new accounts, and large data transfers. These are baseline rules, not a validated detection content pack; tune and evaluate them against representative labeled telemetry before operational use.

## Database operations

```bash
cyberagent-x db-backup --database cyberagent_x.db --output backups/cyberagent-backup.sqlite3
cyberagent-x db-check --database backups/cyberagent-backup.sqlite3
cyberagent-x db-restore --database cyberagent_x.db --input backups/cyberagent-backup.sqlite3 --pre-restore-backup backups/pre-restore.sqlite3 --confirm
cyberagent-x db-prune --database cyberagent_x.db --retention-days 180 --keep-latest 100 --backup backups/pre-retention.sqlite3 --confirm
```

Restore and prune require explicit confirmation and a safety backup. Review the [database operations guidance](docs/DEPLOYMENT.md) before using destructive commands.

## Synthetic lifecycle simulation

The dashboard includes a synthetic scenario runner. The API endpoint is `POST /api/v1/simulations`; the CLI can run the bundled fixture:

```bash
cyberagent-x simulate --input examples/lab-scenario.json --output reports/lab-simulation.json --database reports/lab.sqlite --authorized
```

Simulation accepts only predefined event records and requires `scope.mode=isolated_lab` plus explicit authorization. It does not execute payloads or send traffic. See [simulation guide](docs/SIMULATION.md).

## Optional local AI analysis (Ollama)

The deterministic agents always run. To add an LLM-generated defensive summary, install Ollama locally, pull a model, and enable the optional loopback-only adapter:

```bash
ollama pull qwen2.5:7b
export CYBERAGENT_AI_ENABLED=true
export CYBERAGENT_OLLAMA_BASE_URL=http://127.0.0.1:11434
export CYBERAGENT_OLLAMA_MODEL=qwen2.5:7b
uvicorn cyberagent_x.api:app --reload
```

AI output is supplemental and never changes deterministic risk scores. The adapter only permits a loopback Ollama host, uses structured JSON output, and treats imported evidence as untrusted data. If Ollama is unavailable or returns invalid output, the assessment still completes and records an AI failure event. See [AI integration notes](docs/AI_INTEGRATION.md).

## Import scanner output with CLI
```bash
cyberagent-x ingest --project my-app --format semgrep --input semgrep.json --authorized
cyberagent-x ingest --project my-app --format sarif --input codeql.sarif --output reports/codeql.json --authorized
cyberagent-x ingest --project my-lab --format zap --input zap.json --authorized
```
The CLI creates a JSON report and stores the assessment in SQLite. It never starts a scanner or sends traffic.

## Import through dashboard/API
Dashboard: paste the exported JSON and select its format.
API endpoints:
- `GET /health`
- `POST /api/v1/assessments`
- `POST /api/v1/imports/semgrep`
- `POST /api/v1/imports/sarif`
- `POST /api/v1/imports/zap`
- `GET /api/v1/assessments?limit=20`
- `GET /api/v1/assessments/{assessment_id}`
- `GET /api/v1/assessments/{assessment_id}/export`
- `POST /api/v1/simulations`
- `GET /api/v1/simulations`
- `GET /api/v1/simulations/{simulation_id}`

## Example
Use a bundled fixture:
```bash
cyberagent-x ingest --project cyberagent-demo --format semgrep --input examples/semgrep-sample.json --output reports/demo-report.json --database reports/demo.sqlite --authorized
```

## Verification
```bash
ruff check .
pytest
```
GitHub Actions runs lint and tests on Python 3.11 and 3.12, builds a wheel, verifies the packaged dashboard asset, and builds the Docker image. Check Actions for the latest commit's authoritative result.

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap and acceptance gates](docs/ROADMAP.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Development guide](docs/DEVELOPMENT.md)
- [Scanner import guide](docs/SCANNER_IMPORTS.md)
- [Risk scoring](docs/RISK_SCORING.md)

Secret redaction is best-effort and cannot guarantee removal of every credential format; manually inspect and redact sensitive reports before import.

This remains a research and lab platform until the production readiness checklist in `docs/DEPLOYMENT.md` is fully satisfied. Authentication and coarse RBAC are now available in production mode, but enterprise identity, tested backup/restore, migrations, monitoring, retention controls, security assessment, and operational drills remain necessary.
