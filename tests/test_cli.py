import json

from cyberagent_x.cli import main


def test_cli_imports_semgrep_and_writes_report(tmp_path):
    source = tmp_path / "semgrep.json"
    output = tmp_path / "out" / "report.json"
    database = tmp_path / "db.sqlite"
    source.write_text(json.dumps({"results": [{
        "check_id": "test.rule",
        "path": "src/app.py",
        "extra": {"severity": "WARNING", "message": "Test finding",
                  "metadata": {"cwe": "CWE-79", "confidence": "MEDIUM"}},
    }]}), encoding="utf-8")
    result = main([
        "ingest", "--project", "fixture", "--format", "semgrep",
        "--input", str(source), "--output", str(output),
        "--database", str(database), "--authorized",
    ])
    assert result == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["finding_count"] == 1
    assert report["findings"][0]["cwe"] == "CWE-79"


def test_cli_requires_authorization(tmp_path):
    source = tmp_path / "semgrep.json"
    source.write_text('{"results":[]}', encoding="utf-8")
    assert main(["ingest", "--project", "x", "--format", "semgrep", "--input", str(source)]) == 2


def test_cli_runs_synthetic_scenario(tmp_path):
    source = tmp_path / "scenario.json"
    output = tmp_path / "scenario-report.json"
    database = tmp_path / "scenario.sqlite"
    source.write_text(json.dumps({
        "project_name": "cli-simulation",
        "scenario_name": "test",
        "scope": {"mode": "isolated_lab", "authorized": True},
        "events": [{
            "event_id": "EV-1",
            "timestamp": "2026-12-30T10:00:00Z",
            "event_type": "auth_failure_burst",
            "actor": "synthetic-user",
            "asset": "synthetic-app",
            "description": "Synthetic authentication anomaly",
        }],
    }), encoding="utf-8")
    result = main([
        "simulate", "--input", str(source), "--output", str(output),
        "--database", str(database), "--authorized",
    ])
    assert result == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["simulated"] is True
    assert report["alert_count"] == 1
