"""RFC 5424 / RFC 3164 syslog parser for normalized defensive telemetry."""
import hashlib
import re
from datetime import UTC, datetime

from .schemas import TelemetryEventInput

_PRI = re.compile(r"^<(\d{1,3})>(.*)$")
_RFC5424 = re.compile(
    r"^(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$"
)
_RFC3164 = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.+)$"
)


def _classify(message: str) -> str:
    value = message.lower()
    if any(x in value for x in ("authentication failure", "failed password", "login failed", "invalid user")):
        return "authentication_failure"
    if any(x in value for x in ("malware", "ransomware", "trojan", "virus detected")):
        return "malware_detected"
    if any(x in value for x in ("privilege escalation", "sudo: session opened", "role elevated")):
        return "privilege_escalation"
    if any(x in value for x in ("firewall disabled", "edr disabled", "protection disabled", "agent stopped")):
        return "security_control_disabled"
    if any(x in value for x in ("account created", "useradd", "new user")):
        return "account_created"
    if any(x in value for x in ("process started", "execve", "command executed")):
        return "process_execution"
    return "network_connection"


def parse_syslog_lines(lines: list[str], source: str) -> list[TelemetryEventInput]:
    if not source.strip():
        raise ValueError("source must not be empty")
    events = []
    for number, line in enumerate(lines, 1):
        if len(line) > 8192:
            raise ValueError(f"syslog line {number} exceeds 8192 characters")
        match = _PRI.match(line)
        if not match or int(match.group(1)) > 191:
            raise ValueError(f"syslog line {number} has invalid PRI")
        pri = int(match.group(1))
        facility, severity_code = pri // 8, pri % 8
        rest = match.group(2)
        host, message, timestamp = "unknown-host", rest, datetime.now(UTC).isoformat()
        app = "syslog"
        rfc5424 = _RFC5424.match(rest)
        if rfc5424:
            version, stamp, host, app, procid, msgid, structured, message = rfc5424.groups()
            if stamp != "-":
                try:
                    timestamp = datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(UTC).isoformat()
                except ValueError as exc:
                    raise ValueError(f"syslog line {number} has invalid timestamp") from exc
        else:
            rfc3164 = _RFC3164.match(rest)
            if rfc3164:
                stamp, host, message = rfc3164.groups()
                app = message.split(":", 1)[0][:64] if ":" in message else "syslog"
                try:
                    parsed = datetime.strptime(stamp, "%b %d %H:%M:%S").replace(year=datetime.now(UTC).year, tzinfo=UTC)
                    timestamp = parsed.isoformat()
                except ValueError:
                    pass
        event_type = _classify(message or "")
        severity = "critical" if severity_code <= 1 else "high" if severity_code <= 3 else "medium" if severity_code <= 5 else "low" if severity_code == 6 else "info"
        event_id = "syslog-" + hashlib.sha256(line.encode("utf-8")).hexdigest()
        events.append(TelemetryEventInput(
            event_id=event_id, timestamp=timestamp, source=source[:120],
            event_type=event_type, severity=severity, host=host[:255],
            message=(message or "syslog event")[:4000],
            attributes={"facility": str(facility), "application": app[:80], "protocol": "syslog"},
        ))
    return events
