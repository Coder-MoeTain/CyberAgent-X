# Roadmap and acceptance gates

## M1 — Foundation
- [x] FastAPI API, schemas, settings, SQLite persistence
- [x] Explicit authorization gate
- [x] CI workflow defined
- [x] CI lint defect identified from first run; remediation committed in v0.2.0
- [x] Green CI run on commit 55c7ccdd (Python 3.11/3.12); later commits continue through CI
- [ ] Green CI run for the current release candidate

## M2 — First functional agents and scanner imports
- [x] Intake, threat mapping, risk, response, reporting agents
- [x] Semgrep JSON importer
- [x] CodeQL SARIF importer
- [x] OWASP ZAP JSON importer
- [x] CLI report ingestion and JSON export
- [x] Parser and CLI tests
- [x] Initial parser and CLI integration tests are green on commit 55c7ccdd
- [ ] Verify the expanded suite, AI fallback tests, wheel packaging, and Docker build on latest commit

## M3 — Multi-agent integration
- [x] Sequential orchestration and evidence-backed report
- [ ] Typed inter-agent messages and failure isolation
- [ ] Per-agent execution state and retry policy
- [ ] Labeled evaluation dataset and precision/recall measurement

## M4 — Controlled lab validation
- [x] Evidence-only workflow
- [ ] Add isolated intentionally vulnerable demo fixture
- [ ] Add passive HTTP evidence fixture and correlation tests
- [ ] Active validation remains out of scope until a separately reviewed lab-only adapter includes allowlisting, explicit approval, strict budgets, and kill switch

## M5 — Release candidate
- [ ] Authentication and RBAC
- [ ] Database migrations, backup/restore tests
- [ ] Secret redaction and structured logging
- [ ] Container build and vulnerability scan
- [ ] Full regression suite, reproducible results, SBOM
- [ ] Versioned release

A milestone is complete only when implementation, automated tests, documentation, and CI evidence agree. Untested items remain unchecked.
