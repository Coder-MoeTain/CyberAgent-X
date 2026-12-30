# Changelog

## 0.3.0 — Local dashboard and API scanner imports
- Added a lightweight browser dashboard for local scanner report import and review.
- Added API import endpoints for Semgrep JSON, CodeQL SARIF, and ZAP JSON.
- Centralized assessment execution and authorization checks.
- Added assessment list and report review support.

## 0.2.0 — Scanner import and CLI
- Added local Semgrep JSON, CodeQL SARIF, and OWASP ZAP JSON import adapters.
- Added CLI report ingestion, SQLite persistence, and JSON export.
- Fixed SQLite in-memory persistence and thread-safe connection handling.
- Added parser, storage, and CLI tests.

## 0.1.0 — Initial foundation
- Created FastAPI assessment API and deterministic agent workflow.
- Added SQLite persistence, authorization gate, tests, CI, Dockerfile, and docs.
