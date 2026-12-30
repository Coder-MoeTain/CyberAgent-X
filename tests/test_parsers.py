import json

import pytest

from cyberagent_x.parsers import (
    ImportFormatError,
    load_findings,
    parse_sarif,
    parse_semgrep,
    parse_zap,
)


def test_parse_semgrep():
    findings = parse_semgrep({
        "results": [{
            "check_id": "python.sql-injection",
            "path": "src/db.py",
            "start": {"line": 12},
            "extra": {
                "severity": "ERROR",
                "message": "Possible SQL injection",
                "metadata": {"cwe": ["CWE-89"], "confidence": "HIGH"},
            },
        }]
    })
    assert len(findings) == 1
    assert findings[0].id.endswith(":1")
    assert findings[0].cwe == "CWE-89"
    assert findings[0].severity == "high"
    assert findings[0].confidence == 0.9
    assert findings[0].file_path == "src/db.py"


def test_parse_codeql_sarif():
    findings = parse_sarif({
        "runs": [{
            "tool": {"driver": {"rules": [{
                "id": "py/sql-injection",
                "properties": {"tags": ["security", "external/cwe/cwe-089"]},
            }]}},
            "results": [{
                "ruleId": "py/sql-injection",
                "level": "error",
                "message": {"text": "SQL query uses untrusted input"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "app/query.py"},
                    "region": {"startLine": 8},
                }}],
            }],
        }]
    })
    assert findings[0].cwe == "CWE-89"
    assert findings[0].file_path == "app/query.py"


def test_parse_zap_passive_report():
    findings = parse_zap({
        "site": [{"@name": "http://127.0.0.1:8080", "alerts": [{
            "pluginid": "10021",
            "alert": "X-Content-Type-Options Header Missing",
            "riskcode": "1",
            "confidence": "3",
            "cweid": "693",
            "instances": [
                {"uri": "http://127.0.0.1:8080/", "method": "GET"},
                {"uri": "http://127.0.0.1:8080/login", "method": "GET"},
            ],
        }]}]
    })
    assert len(findings) == 2
    assert findings[0].id != findings[1].id
    assert findings[0].severity == "low"
    assert findings[0].confidence == 0.9
    assert findings[0].cwe == "CWE-693"
    assert findings[0].source == "zap"


def test_malformed_semgrep_report_is_rejected():
    with pytest.raises(ImportFormatError):
        parse_semgrep({"unexpected": []})


def test_load_findings_rejects_oversized_report(tmp_path):
    path = tmp_path / "large.json"
    path.write_text(json.dumps({"results": []}), encoding="utf-8")
    assert load_findings(path, "semgrep") == []
