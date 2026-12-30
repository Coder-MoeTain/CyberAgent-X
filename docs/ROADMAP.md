# Roadmap and acceptance gates

This is a test-gated roadmap, not a declaration that future milestones have shipped.

## M1 — Foundation (this initial implementation)
- [x] FastAPI application and health endpoint
- [x] Request/response schemas
- [x] SQLite persistence
- [x] CI workflow for Python 3.11 and 3.12
- [ ] Execute CI on GitHub and record green run

## M2 — First functional agents
- [x] Intake and evidence normalization
- [x] Unit-tested risk and remediation behavior through API tests
- [ ] Add dedicated tests for each agent and malformed external tool reports
- [ ] Add import adapters for Semgrep and CodeQL JSON with schema-version fixtures

## M3 — Multi-agent integration
- [x] Sequential orchestration and report agent
- [ ] Add typed inter-agent messages and failure isolation
- [ ] Add retry/idempotency policy and persisted per-agent execution state
- [ ] Add evaluation dataset and precision/recall measurement

## M4 — Controlled lab validation
- [x] Evidence-only workflow
- [ ] Build isolated intentionally vulnerable demo fixture
- [ ] Add passive HTTP evidence adapter
- [ ] Only consider active checks via separately reviewed lab-only adapter with explicit allowlist, approval, request budget, and kill switch

## M5 — Release candidate
- [ ] Structured logging and observability
- [ ] Database migrations and backup/restore tests
- [ ] Container build and vulnerability scan
- [ ] Full regression suite and documented reproducible results
- [ ] Versioned release with SBOM

## Definition of Done
A task is done only when implementation, tests, docs, and CI evidence agree. Untested or blocked items remain unchecked.
