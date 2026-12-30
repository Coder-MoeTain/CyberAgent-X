# Architecture

## Design principles
1. Authorization first: assessment and simulation requests require explicit scope authorization.
2. Evidence in, evidence out: scanner reports are imported; the platform does not scan arbitrary targets.
3. Deterministic baseline: findings and risk scores are computed by deterministic code.
4. Local AI is supplemental: optional Ollama summaries cannot modify findings or scores.
5. Auditability: reports include agent execution names and event timestamps.
6. Human control: remediation is guidance only; no target systems are modified.

## Components
- **Dashboard:** local browser UI for report import, simulation, and review.
- **API:** FastAPI request validation, assessment, simulation, and retrieval.
- **Orchestrator:** deterministic intake, threat-context, risk, response, and reporting agents.
- **Scanner adapters:** Semgrep JSON, CodeQL SARIF, and OWASP ZAP JSON importers.
- **Synthetic simulator:** data-only event scenario processing; no payload execution or network traffic.
- **Detection/correlation:** maps predefined synthetic event types to contextual ATT&CK technique references and correlates stages by actor and asset.
- **Risk:** reproducible severity/confidence scoring.
- **Response:** defensive remediation guidance.
- **Optional local AI:** loopback-only Ollama narrative analysis over redacted findings.
- **Storage:** SQLite persistence for assessments and simulations.

## Assessment data flow
Operator -> local scanner export -> import adapter -> authorization gate -> deterministic agent pipeline -> optional local AI narrative -> report -> SQLite.

## Simulation data flow
Operator -> synthetic JSON scenario -> isolated-lab authorization gate -> scenario simulator -> detection/risk/correlation -> optional local AI narrative -> simulation report -> SQLite.

## Important interpretation limits
CWE weakness identifiers do not prove ATT&CK behavior. ATT&CK IDs in synthetic simulations are contextual labels attached to predefined event categories, not evidence that a real technique occurred. Correlation is a simple deterministic heuristic and is not a validated detection model.
