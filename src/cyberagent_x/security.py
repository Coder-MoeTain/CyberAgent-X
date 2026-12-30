"""Best-effort redaction for common secrets in imported evidence."""
import re

_PATTERNS = [
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/-]+=*"),
    re.compile(
        r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)"
        r"(\s*[:=]\s*)([\"']?)[^\s,;\"']+"
    ),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?"
        r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        re.DOTALL,
    ),
]


def redact_text(value: str) -> tuple[str, int]:
    """Redact common credential formats; returns sanitized text and replacement count."""
    redacted = value
    count = 0
    for pattern in _PATTERNS:
        redacted, replacements = pattern.subn(r"\1[REDACTED]" if pattern.groups else "[REDACTED]", redacted)
        count += replacements
    return redacted, count


def sanitize_findings(findings):
    """Return copied findings with title/evidence redacted and total redaction count."""
    sanitized = []
    total = 0
    for finding in findings:
        title, title_count = redact_text(finding.title)
        evidence, evidence_count = redact_text(finding.evidence)
        total += title_count + evidence_count
        sanitized.append(finding.model_copy(update={"title": title, "evidence": evidence}))
    return sanitized, total



def sanitize_simulation_events(events):
    """Redact common secrets from synthetic event text before persistence or AI review."""
    from .security import redact_text
    sanitized = []
    total = 0
    for event in events:
        actor, actor_count = redact_text(event.actor)
        asset, asset_count = redact_text(event.asset)
        description, description_count = redact_text(event.description)
        total += actor_count + asset_count + description_count
        sanitized.append(event.model_copy(update={
            "actor": actor,
            "asset": asset,
            "description": description,
        }))
    return sanitized, total
