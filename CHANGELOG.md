# Changelog

## 0.4.0 — Synthetic lifecycle simulation
- Added data-only synthetic attack lifecycle scenarios with predefined event categories.
- Added detection labels, risk scoring, and actor/asset stage correlation.
- Added simulation API, CLI command, SQLite persistence, dashboard workflow, and sample scenario.
- Added AI narrative analysis support for simulation alerts.

## 0.3.0 — Dashboard, API imports, and report export
- Added a local browser dashboard for scanner report import and review.
- Added API import endpoints for Semgrep JSON, CodeQL SARIF, and ZAP JSON.
- Added downloadable JSON assessment reports.
- Added best-effort redaction of common credentials from evidence before persistence.
- Added optional loopback-only Ollama analysis for supplemental defensive summaries.
- Added synthetic attack-lifecycle simulation, detection labels, correlation, API/CLI workflows, and dashboard support.
- Added Docker Compose deployment with loopback-only port publishing.
- Hardened scanner report parsing and agent configuration.

## 0.2.0 — Scanner import and CLI
- Added local Semgrep JSON, CodeQL SARIF, and OWASP ZAP JSON import adapters.
- Added CLI report ingestion, SQLite persistence, and JSON export.
- Fixed SQLite in-memory persistence and thread-safe connection handling.
- Added parser, storage, and CLI tests.

## 0.1.0 — Initial foundation
- Created FastAPI assessment API and deterministic agent workflow.
- Added SQLite persistence, authorization gate, tests, CI, Dockerfile, and docs.
