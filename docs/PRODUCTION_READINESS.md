# Production SOC release readiness

## Current release gate

**Status: NOT APPROVED FOR PRODUCTION SOC DEPLOYMENT.** The repository contains a feature-complete research/lab MVP and several production-hardening controls, but the gates below require environment-specific evidence and infrastructure that cannot be proven by unit tests alone.

## Implemented and CI-verifiable

- Bearer RBAC and configurable OIDC JWT verification with issuer/audience/JWKS validation and MFA `amr` enforcement.
- Syslog, CEF, normalized telemetry, and Windows Event Log HTTPS collection examples.
- Cross-batch correlation, incident workflow, evidence digest, STIX IOC import and ATT&CK mapping.
- Dashboard alert queue, incident workflow, evidence attachment, and IOC matching.
- SQLite backup/restore/retention, health/readiness endpoints, Prometheus metrics.
- Python 3.11/3.12 CI, automated tests, packaging, Docker build, dependency audit, SBOM, and Trivy image scan.

## Required external acceptance evidence

- [ ] Identity provider integration tested in staging, including MFA, token rotation, logout/revocation behavior, group mapping, and emergency access.
- [ ] Collector fleet rollout with signed binaries/scripts, durable checkpoints, mTLS or equivalent device identity, retries, backpressure, and clock synchronization.
- [ ] Real telemetry corpus with documented source coverage, labels, detection precision/recall, false-positive rate, and analyst review.
- [ ] PostgreSQL HA, durable queue, object-storage evidence, multi-replica deployment, and tested failover. The current backend is SQLite and single-node.
- [ ] WORM/immutable evidence storage, signed manifests, legal hold, and chain-of-custody procedures.
- [ ] Independent penetration test, threat model review, access-control review, container/runtime hardening review, and remediation of all high/critical findings.
- [ ] Load test against the target production topology with agreed throughput, latency, error-rate, and recovery objectives.
- [ ] Encrypted off-site backups and successful disaster-recovery exercise with measured RPO/RTO.
- [ ] On-call runbooks, incident severity matrix, escalation path, maintenance process, and 24/7 monitoring ownership.
- [ ] Data protection, retention, regulatory, and licensing approval for imported evidence and threat-intelligence feeds.

## Read-only load probe

Run only against an environment you own and are authorized to test. The default target is local and the tool only issues GET requests.

```bash
python scripts/load_probe.py --url http://127.0.0.1:8000/health/ready --requests 200 --concurrency 10
```

Remote targets require an explicit opt-in:

```bash
python scripts/load_probe.py --url https://soc-staging.example/health/ready --requests 1000 --concurrency 25 --allow-remote
```

## Security smoke checks

```bash
python scripts/security_smoke.py --url http://127.0.0.1:8000
python scripts/security_smoke.py --url https://soc-staging.example --expect-auth --allow-remote
```

The smoke script checks liveness, readiness, and unauthenticated access to a protected read endpoint. It is not a penetration test.

## Release decision

A passing GitHub Actions run is necessary but not sufficient. Do not set a production-ready label or expose this service to untrusted networks until every applicable external acceptance item is evidenced, reviewed, and signed off by the service owner and security team.
