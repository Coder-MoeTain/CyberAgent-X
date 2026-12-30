# Scanner report imports

CyberAgent-X consumes report files; it does not launch scanners or make network requests.

## Semgrep
Example:
```bash
semgrep scan --config auto --json --output semgrep.json /path/to/authorized/source
cyberagent-x ingest --project my-app --format semgrep --input semgrep.json --authorized
```

## CodeQL
Create and analyze a database using the CodeQL CLI in your authorized repository, then export SARIF:
```bash
codeql database create codeql-db --language=python --source-root=/path/to/authorized/source
codeql database analyze codeql-db --format=sarif-latest --output=codeql.sarif
cyberagent-x ingest --project my-app --format sarif --input codeql.sarif --authorized
```
The exact CodeQL language and build mode depend on the repository being analyzed.

## OWASP ZAP
Export a JSON report from an authorized passive scan or isolated lab:
```bash
cyberagent-x ingest --project my-lab --format zap --input zap-report.json --authorized
```
The importer parses ZAP's traditional JSON report structure. It does not initiate active scans.

## Data handling
Scanner reports may contain internal paths, URLs, snippets, or secrets. Review and redact sensitive content before importing or sharing reports. Keep reports and the SQLite database access-controlled.
