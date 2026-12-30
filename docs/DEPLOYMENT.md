# Deployment and operations guide

## Development mode
Development mode keeps authentication disabled for local test fixtures. Bind only to loopback:
`uvicorn cyberagent_x.api:app --host 127.0.0.1 --port 8000`.

## Production mode: mandatory API authentication
Production startup fails closed unless authentication is enabled and three unique role tokens are supplied. Generate each token independently with a cryptographically secure generator, for example:
`python -c "import secrets; print(secrets.token_urlsafe(48))"`.

Set these environment variables through a secret manager or protected environment file (never commit real values):
- `CYBERAGENT_ENVIRONMENT=production`
- `CYBERAGENT_AUTH_ENABLED=true`
- `CYBERAGENT_API_TOKENS=admin=ADMIN_TOKEN;analyst=ANALYST_TOKEN;viewer=VIEWER_TOKEN`
- `CYBERAGENT_DATABASE_PATH=/var/lib/cyberagent/cyberagent.sqlite3`

Role permissions:
- **admin** and **analyst**: dashboard, read, import, assessment, and simulation operations.
- **viewer**: dashboard and read-only API operations.

Send tokens using `Authorization: Bearer YOUR_TOKEN`. Never put tokens in URLs, browser storage, source control, screenshots, or logs. Rotate tokens by updating the secret store and restarting the service. This initial RBAC uses operator-managed static bearer tokens; it is not a substitute for enterprise SSO, MFA, per-user identity, or a centralized identity provider.

## Telemetry ingestion boundary

The normalized telemetry API is protected by analyst/admin bearer roles. A collector sends batches to `POST /api/v1/telemetry/events`; CEF gateways can submit records to `POST /api/v1/telemetry/cef`. Events are bounded, validated, de-duplicated by event ID, and common credential patterns are redacted before persistence. Read-only users can inspect `/api/v1/telemetry/events` and `/api/v1/telemetry/alerts`.

CEF import is currently an HTTP adapter for offline exports or a trusted upstream gateway; this release does not open a native syslog listener. Endpoint agents, collector certificate identity, per-source credentials, message-queue buffering, and exactly-once delivery across external systems are not implemented. Place a trusted collector/gateway in front of the API, authenticate that collector at the gateway, restrict source networks, and treat the event `source` field as untrusted metadata until cryptographic source identity is implemented. Do not connect arbitrary internet-facing senders directly.

The initial rule pack is intentionally small and deterministic. It must be tuned, measured for false positives/false negatives, and validated against labeled local telemetry before it is used for incident decisions.

## Syslog and Windows Event Log collectors

The API provides an RFC 5424 / RFC 3164 syslog import endpoint and a TLS TCP relay example. The relay binds to loopback by default; change the bind address only on a protected collector host, install a trusted certificate, and restrict inbound TCP/6514 at the host/network firewall. The relay requires TLS 1.2 or newer and forwards upstream using HTTPS certificate validation. It uses a static upstream bearer token, so store that token in a protected service environment and rotate it; do not put it on the command line in shared process listings in a high-security deployment. Prefer a dedicated collector identity and mTLS at a gateway for production.

The Windows Event Log forwarder is a PowerShell example for approved Windows hosts. It requires HTTPS and a bearer token, defaults to System and Application channels, and requires explicit opt-in for the Security channel. Run it as a dedicated least-privilege service identity using Windows Credential Manager/DPAPI or an enterprise secret manager; do not place the token in scheduled-task arguments. The sample uses a lookback window and stable event identifiers, but does not yet implement durable checkpoints, event subscription bookmarks, Windows service packaging, or a signed update channel. Those are required before broad fleet rollout.

These collectors are reference implementations. Validate event coverage, permissions, TLS trust, clock synchronization, retry/backpressure, and duplicate behavior in a staging environment before production use.

## Correlation rules and tuning

Correlation queries persisted events from the last 15 minutes (bounded to 5,000 events per evaluation). Initial rules identify repeated authentication failures for a host/account, account creation followed by privilege escalation on a host, and malware activity combined with a disabled security control. Alert fingerprints reduce duplicate persistence. These starter rules are not a substitute for a tested detection engineering lifecycle: define expected coverage, use representative labeled telemetry, measure precision/recall and alert volume, version rule packs, and require analyst approval for response actions. No automatic containment is performed.

## Incident case management and evidence

Incidents are created from known alert records and enforce a controlled status flow: open, triaged, in progress, contained, resolved, and closed. Resolution requires an analyst summary. Assignment and status changes create activity records. Evidence records are bounded to 100 KB, redacted for common secrets, and stored with a SHA-256 digest. The digest is an integrity aid, not a digital signature or chain-of-custody attestation. Restrict evidence access, encrypt database volumes and backups, synchronize system clocks, and define legal hold/retention procedures before storing regulated or sensitive evidence. This version does not yet provide immutable WORM storage, external timestamping, evidence export signing, or per-field access controls.

## Threat intelligence and MITRE ATT&CK

STIX 2.1 bundles are imported through the authenticated API. The initial parser accepts IPv4, domain, and SHA-256 file indicators and extracts MITRE ATT&CK technique IDs from explicit STIX `indicates` relationships. It does not infer a technique mapping from an IOC alone. Import only feeds with known provenance; review publisher identity, indicator confidence, valid time, expiry, and licensing. The current integration is not a TAXII client and does not automatically retrieve or update feeds. IOC matching is an analyst-triggered bounded evaluation over recent telemetry; it does not automatically block network traffic or isolate endpoints.

## SOC dashboard operations

The dashboard is served by the API and uses bearer authentication. The token is held in page memory and is not written to browser local/session storage. Use a viewer token for read-only monitoring and an analyst/admin token for incident creation and updates. Do not share analyst tokens or use a shared browser profile for privileged operations. The initial static-token role model does not provide per-person attribution; configure an identity provider before multi-analyst production use.

The alert queue and case list poll on manual refresh; this release does not yet provide WebSocket push, alert acknowledgement/assignment controls at field granularity, or a dedicated evidence download viewer. Treat the dashboard as an analyst workflow starter, not a complete SOC console.

## OIDC SSO, MFA, and fine-grained RBAC

For enterprise SSO, configure the identity provider to issue signed access tokens for the CyberAgent-X API audience. Enable OIDC and provide the exact issuer, audience, and HTTPS JWKS endpoint:

```bash
CYBERAGENT_AUTH_ENABLED=true
CYBERAGENT_OIDC_ENABLED=true
CYBERAGENT_OIDC_ISSUER=https://identity.example.org/
CYBERAGENT_OIDC_AUDIENCE=cyberagent-x
CYBERAGENT_OIDC_JWKS_URL=https://identity.example.org/.well-known/jwks.json
CYBERAGENT_OIDC_ROLE_CLAIM=roles
CYBERAGENT_OIDC_REQUIRE_MFA=true
```

The service verifies the JWT signature using the provider JWKS, issuer, audience, expiry, issue time, and subject. It rejects tokens without an MFA method in `amr` (`mfa`, `otp`, `hwk`, `sms`, or `webauthn`). Configure the IdP to enforce MFA and protect role assignment; the API only validates the claims and does not perform authenticator enrollment, TOTP challenge, or recovery-code handling.

Supported role claims are `admin`, `soc_manager`, `analyst`, `responder`, `auditor`, and `viewer`. Admin has full access; SOC manager/analyst/responder can perform operational writes; auditor/viewer are read-only. This is coarse role-based API authorization, not yet resource/tenant/field-level ABAC. Validate role claim format and MFA claim behavior with your actual IdP before enabling production. Do not trust unverified custom claims or use ID tokens where the provider's access-token profile is required.

## Health, metrics, and container hardening

Use `GET /health/live` for process liveness and `GET /health/ready` for database readiness. The readiness probe executes SQLite quick_check and reports schema version plus operational counts. Scrape `GET /metrics` using a read-authorized bearer token; metrics include HTTP request totals and latency histograms labeled by method, route template, and status. Keep the metrics endpoint on a trusted monitoring network and avoid exposing it publicly.

The Docker image runs as a non-root user. Compose enables a read-only root filesystem, drops Linux capabilities, enables no-new-privileges, mounts a small noexec /tmp, and retains a writable persistent data volume. The included Compose file binds the API to loopback and is intended for a single node.

The present database backend is SQLite. The service is not safe to scale horizontally by sharing its database file. PostgreSQL HA, a durable distributed queue, object-storage evidence, and tested multi-node failover are not yet implemented. Follow [HA architecture](HA_ARCHITECTURE.md) before designing a multi-node rollout.

## Network and TLS
Place the service behind a maintained TLS reverse proxy, restrict inbound access by firewall/VPN, and keep the application port private. Do not expose Uvicorn directly to the public internet. Configure proxy request-size/time limits and trusted proxy behavior deliberately. Keep the dashboard private because it can display sensitive findings.

## Database backup, restore, and retention

The database layer enables SQLite WAL mode and full synchronous durability for file-backed databases. Schema version metadata and an independent system audit stream are initialized automatically.

Create a consistent online backup:
```bash
cyberagent-x db-backup --database /var/lib/cyberagent/cyberagent.sqlite3 --output /secure-backups/cyberagent-backup.sqlite3
```
Verify integrity and required tables:
```bash
cyberagent-x db-check --database /secure-backups/cyberagent-backup.sqlite3
```
Restore only after verifying the source and taking a mandatory pre-restore safety backup:
```bash
cyberagent-x db-restore --database /var/lib/cyberagent/cyberagent.sqlite3 --input /secure-backups/cyberagent-backup.sqlite3 --pre-restore-backup /secure-backups/pre-restore.sqlite3 --confirm
```
Apply retention only after a backup and explicit confirmation:
```bash
cyberagent-x db-prune --database /var/lib/cyberagent/cyberagent.sqlite3 --retention-days 180 --keep-latest 100 --backup /secure-backups/pre-retention.sqlite3 --confirm
```
Retention deletes older assessment and simulation records while retaining the configured newest records; assessment-linked audit rows are removed with their assessment. A system-level audit record stores the maintenance event. Retention is destructive and must be approved against the organization's legal, regulatory, and incident-response retention policy.

Encrypt backups at rest and in transit, restrict access, define recovery-point and recovery-time objectives, and test restores regularly. The CLI backup is an online SQLite backup, not an encrypted backup service; encryption, off-site replication, scheduling, and restore drills must be supplied by the deployment environment.

## Operational readiness checklist
- [ ] TLS, firewall/VPN, and private application network
- [ ] Unique production tokens stored in a secret manager
- [ ] Tested encrypted backups and restore procedure
- [ ] Monitoring, alerting, log forwarding, and incident runbooks
- [ ] Retention policy and data-owner approval
- [ ] Security assessment, dependency review, SBOM, and container scan
- [ ] Load, resilience, and restore drills
- [ ] SSO/MFA and per-user audit identity for enterprise deployments

This milestone adds application-level bearer authentication and coarse RBAC. It does not by itself make CyberAgent-X a production SOC platform; complete the remaining operational and security gates before production use.
