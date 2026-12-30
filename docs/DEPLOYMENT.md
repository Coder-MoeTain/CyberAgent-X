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

## Network and TLS
Place the service behind a maintained TLS reverse proxy, restrict inbound access by firewall/VPN, and keep the application port private. Do not expose Uvicorn directly to the public internet. Configure proxy request-size/time limits and trusted proxy behavior deliberately. Keep the dashboard private because it can display sensitive findings.

## Backups and recovery
Back up SQLite with its online backup API or a consistent filesystem snapshot while the application is quiesced. Encrypt backups, restrict access, define retention and recovery-point objectives, and test restores regularly. Copying a live SQLite file is not a guaranteed consistent backup.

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
