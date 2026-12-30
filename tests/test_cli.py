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
