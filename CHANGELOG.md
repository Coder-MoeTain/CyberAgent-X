# Changelog

## 0.2.0 — Scanner import and CLI
- Added local Semgrep JSON, CodeQL SARIF, and OWASP ZAP JSON import adapters.
- Added CLI report ingestion, SQLite persistence, and JSON export.
- Added API assessment listing.
- Fixed SQLite in-memory persistence and thread-safe connection handling.
- Fixed lint issues found by the initial GitHub Actions run.
- Added parser, storage, and CLI tests.

## 0.1.0 — Initial foundation
- Created FastAPI assessment API and deterministic agent workflow.
- Added SQLite persistence, authorization gate, tests, CI, Dockerfile, and docs.
