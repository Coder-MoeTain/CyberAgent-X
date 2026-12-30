"""Import adapters for local Semgrep JSON, CodeQL SARIF, and ZAP JSON exports."""
import json
import re
from pathlib import Path
from typing import Any

from .schemas import FindingInput

_CWE_RE = re.compile(r"CWE-(\d{1,5})", re.IGNORECASE)


class ImportFormatError(ValueError):
    """Raised when an imported scanner report is malformed or unsupported."""


def _cwe(value: Any) -> str | None:
    if isinstance(value, list):
        value = " ".join(str(item) for item in value)
    raw = str(value or "")
    match = _CWE_RE.search(raw)
    if match:
        return f"CWE-{int(match.group(1))}"
    if raw.strip().isdigit():
        return f"CWE-{int(raw.strip())}"
    return None


def _severity(value: Any) -> str:
    normalized = str(value or "").strip().lower()
    mapping = {
        "critical": "critical", "error": "high", "high": "high",
        "warning": "medium", "medium": "medium", "note": "low",
        "low": "low", "info": "info", "informational": "info",
        "3": "high", "2": "medium", "1": "low", "0": "info",
    }
    return mapping.get(normalized, "medium")


def _confidence(value: Any) -> float:
    if isinstance(value, (int, float)):
        if value in (1, 2, 3):
            return {1: 0.5, 2: 0.7, 3: 0.9}[int(value)]
        return max(0.0, min(1.0, float(value)))
    return {"high": 0.9, "medium": 0.7, "low": 0.5, "3": 0.9, "2": 0.7, "1": 0.5}.get(
        str(value or "").lower(), 0.7
    )


def _relative_path(value: Any) -> str | None:
    if not value:
        return None
    path = str(value).replace("\\", "/").lstrip("/")
    parts = [part for part in path.split("/") if part not in ("", ".", "..")]
    return "/".join(parts)[:500] or None


def _finding(
    identifier: str,
    title: str,
    severity: Any,
    confidence: Any,
    source: str,
    evidence: str,
    cwe: Any = None,
    file_path: Any = None,
) -> FindingInput:
    return FindingInput(
        id=identifier[:80] or f"{source}-finding",
        title=title[:240] or "Unspecified finding",
        cwe=_cwe(cwe),
        severity=_severity(severity),
        confidence=_confidence(confidence),
        source=source,
        evidence=evidence[:4000] or "No evidence description supplied.",
        file_path=_relative_path(file_path),
    )


def parse_semgrep(data: dict[str, Any]) -> list[FindingInput]:
    results = data.get("results")
    if not isinstance(results, list):
        raise ImportFormatError("Semgrep JSON must contain a results array.")
    findings = []
    for index, item in enumerate(results, start=1):
        if not isinstance(item, dict):
            raise ImportFormatError(f"Semgrep result {index} must be an object.")
        extra = item.get("extra") or {}
        if not isinstance(extra, dict):
            raise ImportFormatError(f"Semgrep result {index} has invalid extra metadata.")
        metadata = extra.get("metadata") or {}
        if not isinstance(metadata, dict):
            metadata = {}
        start = item.get("start") or {}
        if not isinstance(start, dict):
            start = {}
        path = item.get("path")
        line = start.get("line")
        location = f"{path}:{line}" if path and line else str(path or "unknown location")
        findings.append(_finding(
            f"{item.get('check_id') or 'semgrep'}:{index}",
            str(item.get("check_id") or "Semgrep finding"),
            extra.get("severity", "warning"),
            metadata.get("confidence", "medium"),
            "semgrep",
            f"{location}: {extra.get('message') or 'Semgrep rule matched.'}",
            metadata.get("cwe") or metadata.get("cwe_id"),
            path,
        ))
    return findings


def parse_sarif(data: dict[str, Any]) -> list[FindingInput]:
    runs = data.get("runs")
    if not isinstance(runs, list):
        raise ImportFormatError("SARIF must contain a runs array.")
    findings = []
    for run_index, run in enumerate(runs):
        if not isinstance(run, dict):
            raise ImportFormatError(f"SARIF run {run_index} must be an object.")
        tool = run.get("tool") or {}
        driver = tool.get("driver") or {} if isinstance(tool, dict) else {}
        raw_rules = driver.get("rules") or [] if isinstance(driver, dict) else []
        if not isinstance(raw_rules, list):
            raise ImportFormatError(f"SARIF run {run_index} has invalid rules.")
        rules = {
            rule.get("id"): rule for rule in raw_rules if isinstance(rule, dict)
        }
        results = run.get("results") or []
        if not isinstance(results, list):
            raise ImportFormatError(f"SARIF run {run_index} has invalid results.")
        for index, result in enumerate(results, start=1):
            if not isinstance(result, dict):
                raise ImportFormatError(f"SARIF result {index} must be an object.")
            rule_id = str(result.get("ruleId") or f"sarif-{run_index}-{index}")
            rule = rules.get(rule_id) or {}
            message_data = result.get("message") or {}
            message = message_data.get("text") if isinstance(message_data, dict) else None
            message = message or rule_id
            locations = result.get("locations") or []
            physical = {}
            if locations and isinstance(locations[0], dict):
                physical = locations[0].get("physicalLocation") or {}
            artifact = physical.get("artifactLocation") or {} if isinstance(physical, dict) else {}
            region = physical.get("region") or {} if isinstance(physical, dict) else {}
            uri = artifact.get("uri") if isinstance(artifact, dict) else None
            line = region.get("startLine") if isinstance(region, dict) else None
            path = f"{uri}:{line}" if uri and line else uri
            properties = result.get("properties") or {}
            if not isinstance(properties, dict):
                properties = {}
            rule_properties = rule.get("properties") or {}
            if not isinstance(rule_properties, dict):
                rule_properties = {}
            tags = properties.get("tags") or rule_properties.get("tags") or []
            cwe_value = properties.get("cwe") or tags
            findings.append(_finding(
                f"{rule_id}:{run_index}:{index}",
                str(message),
                result.get("level", "warning"),
                properties.get("confidence", "medium"),
                "sarif",
                f"{path or 'unknown location'}: {message}",
                cwe_value,
                uri,
            ))
    return findings


def parse_zap(data: dict[str, Any]) -> list[FindingInput]:
    sites = data.get("site")
    if not isinstance(sites, list):
        raise ImportFormatError("ZAP JSON must contain a site array.")
    findings = []
    for site_index, site in enumerate(sites):
        if not isinstance(site, dict):
            raise ImportFormatError(f"ZAP site {site_index} must be an object.")
        alerts = site.get("alerts") or []
        if not isinstance(alerts, list):
            raise ImportFormatError(f"ZAP site {site_index} has invalid alerts.")
        for alert_index, alert in enumerate(alerts, start=1):
            if not isinstance(alert, dict):
                raise ImportFormatError(f"ZAP alert {alert_index} must be an object.")
            instances = alert.get("instances") or [{}]
            if not isinstance(instances, list):
                raise ImportFormatError(f"ZAP alert {alert_index} has invalid instances.")
            for instance_index, instance in enumerate(instances, start=1):
                if not isinstance(instance, dict):
                    raise ImportFormatError(f"ZAP instance {instance_index} must be an object.")
                uri = instance.get("uri") or site.get("@name") or "unknown URL"
                evidence = " | ".join(
                    str(part) for part in (
                        alert.get("desc"), instance.get("method"),
                        instance.get("param"), instance.get("evidence"),
                    ) if part
                )
                findings.append(_finding(
                    f"{alert.get('pluginid') or f'zap-{site_index}-{alert_index}'}:{instance_index}",
                    str(alert.get("alert") or "ZAP passive alert"),
                    alert.get("riskcode", "1"),
                    alert.get("confidence", "medium"),
                    "zap",
                    f"{uri}: {evidence or 'ZAP alert instance.'}",
                    alert.get("cweid"),
                    None,
                ))
    return findings


def load_findings(path: str | Path, fmt: str) -> list[FindingInput]:
    source = Path(path)
    if not source.is_file():
        raise ImportFormatError(f"Input file does not exist: {source}")
    if source.stat().st_size > 25 * 1024 * 1024:
        raise ImportFormatError("Input report exceeds the 25 MiB import limit.")
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ImportFormatError(f"Input is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ImportFormatError("Scanner report root must be a JSON object.")
    parsers = {"semgrep": parse_semgrep, "sarif": parse_sarif, "zap": parse_zap}
    try:
        parser = parsers[fmt.lower()]
    except KeyError as exc:
        raise ImportFormatError(f"Unsupported format: {fmt}") from exc
    try:
        return parser(data)
    except ImportFormatError:
        raise
    except (AttributeError, TypeError, KeyError, ValueError) as exc:
        raise ImportFormatError(f"Malformed {fmt} report: {exc}") from exc
