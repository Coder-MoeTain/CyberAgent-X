"""Parser for Common Event Format (CEF) records; no network listener is opened."""
import hashlib
import re
from datetime import UTC, datetime

from .schemas import TelemetryEventInput

_PIPE = re.compile(r"(?<!\\)\|")
_EXTENSION_KEY = re.compile(r"(?:^|\s)([A-Za-z][A-Za-z0-9]*)=")


def _unescape(value: str) -> str:
    return value.replace(r"\|", "|").replace(r"\\", "\\")


def _extensions(value: str) -> dict[str, str]:
    matches = list(_EXTENSION_KEY.finditer(value))
    result = {}
    for index, match in enumerate(matches):
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(value)
        item = _unescape(value[start:end].strip())
        if item:
            result[match.group(1)] = item[:500]
        if len(result) >= 20:
            break
    return result


def _severity(value: str) -> str:
    try:
        score = int(value)
    except ValueError:
        return value.lower() if value.lower() in {"critical", "high", "medium", "low", "info"} else "info"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low" if score > 0 else "info"


def _event_type(name: str, extension: dict[str, str]) -> str:
    text = " ".join([name, extension.get("msg", ""), extension.get("cat", "")]).lower()
    if any(term in text for term in ("authentication failure", "login failed", "failed login", "invalid password")):
        return "authentication_failure"
    if any(term in text for term in ("malware", "virus", "ransomware", "trojan")):
        return "malware_detected"
    if any(term in text for term in ("privilege escalation", "privilege granted", "role elevated")):
        return "privilege_escalation"
    if any(term in text for term in ("control disabled", "agent stopped", "protection disabled")):
        return "security_control_disabled"
    if any(term in text for term in ("exfiltration", "large transfer", "data transfer", "upload")):
        return "data_transfer"
    if "process" in text:
        return "process_execution"
    if any(term in text for term in ("account created", "user created")):
        return "account_created"
    return "network_connection"


def _timestamp(extension: dict[str, str]) -> str:
    raw = extension.get("rt") or extension.get("end") or extension.get("start")
    if raw:
        try:
            epoch = int(raw)
            if epoch > 10_000_000_000:
                epoch /= 1000
            return datetime.fromtimestamp(epoch, UTC).isoformat()
        except (ValueError, OverflowError, OSError):
            pass
    return datetime.now(UTC).isoformat()


def parse_cef_lines(lines: list[str], source: str) -> list[TelemetryEventInput]:
    """Convert CEF lines into validated normalized telemetry events."""
    if not source.strip():
        raise ValueError("source must not be empty")
    events = []
    for line_number, line in enumerate(lines, start=1):
        if len(line) > 8192:
            raise ValueError(f"CEF line {line_number} exceeds the 8192 character limit")
        parts = _PIPE.split(line, maxsplit=7)
        if len(parts) != 8 or not parts[0].startswith("CEF:"):
            raise ValueError(f"CEF line {line_number} has an invalid header")
        name = _unescape(parts[5])
        extension = _extensions(parts[7])
        host = extension.get("dvchost") or extension.get("dhost") or extension.get("shost") or "unknown-device"
        event_type = _event_type(name, extension)
        event_id = "cef-" + hashlib.sha256(line.encode("utf-8")).hexdigest()
        message = name or parts[4] or "CEF event"
        return_message = (message + (": " + extension["msg"] if extension.get("msg") else ""))[:4000]
        attributes = {
            "cef_version": parts[0][4:],
            "device_vendor": _unescape(parts[1])[:120],
            "device_product": _unescape(parts[2])[:120],
            "signature_id": _unescape(parts[4])[:120],
        }
        for key in ("bytes", "act", "outcome", "cat"):
            if key in extension:
                attributes[key] = extension[key][:500]
        events.append(TelemetryEventInput(
            event_id=event_id,
            timestamp=_timestamp(extension),
            source=source[:120],
            event_type=event_type,
            severity=_severity(parts[6]),
            host=host[:255],
            actor=extension.get("suser"),
            source_ip=extension.get("src"),
            destination_ip=extension.get("dst"),
            message=return_message,
            attributes=attributes,
        ))
    return events
