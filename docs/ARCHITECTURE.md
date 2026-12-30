# Architecture

## Design principles
1. Authorization first: every assessment requires explicit `scope.authorized=true`.
2. Evidence in, evidence out: this version processes supplied findings; it does not discover or exploit targets.
3. Deterministic baseline: no LLM output is trusted as a security decision.
4. Auditability: each assessment carries agent names and event timestamps; records are persisted.
5. Human control: remediation is guidance only; no changes are made to target systems.

## Components
- **API:** FastAPI request validation and retrieval.
- **Orchestrator:** deterministic sequential agent execution.
- **Intake:** validates and normalizes evidence contracts.
- **Threat Intel:** maps selected CWE identifiers to contextual ATT&CK tactic references. These mappings are hypotheses, not proof of observed tactics.
- **Risk:** reproducible severity/confidence scoring.
- **Response:** CWE-specific defensive recommendations.
- **Reporting:** severity distribution and consolidated evidence.
- **Storage:** SQLite assessment and audit tables.

## Data flow
Operator -> API validation -> authorization gate -> agent pipeline -> report -> SQLite -> report retrieval.

## Future LLM boundary
An LLM adapter, when justified, must be read-only by default, use structured outputs, treat source files and evidence as untrusted data (including prompt-injection content), redact secrets, log model/version/configuration, and require deterministic policy validation before any result is accepted.
