# Threat model and safety boundaries

## Assets
- Source code and uploaded security evidence
- Assessment reports and audit history
- Authorization scope and project configuration
- Credentials or tokens accidentally present in evidence

## Threats
- Prompt injection embedded in comments, READMEs, logs, or HTTP evidence
- Malicious or oversized imported files
- Path traversal and unsafe file references
- Unauthorized target selection
- False positives and unsupported threat attribution
- Secret leakage through logs, reports, or model providers

## Controls in the current implementation
- Explicit authorization boolean required
- No network scanning, shell execution, exploit generation, or target mutation
- Pydantic schema validation and bounded fields
- Relative-path validation for evidence file labels
- Deterministic scoring and transparent recommendations
- Local SQLite persistence
- Best-effort redaction of common credential patterns before persistence and local LLM use

## Required before production
- Authentication and role-based access control
- More comprehensive secret detection/redaction and independent validation (current regex-based redaction is best-effort only)
- Upload size/type limits and malware-safe parsing
- Tenant isolation, encryption at rest, retention controls
- Prompt-injection-resistant LLM integration and output validation
- Signed audit records and centralized monitoring
- Human approval for any response action

## Out of scope
Credential attacks, phishing generation, malware development or execution, persistence, stealth/evasion, exfiltration, exploitation of public targets, and autonomous offensive actions.
