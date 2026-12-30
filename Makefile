PYTHON ?= python3

.PHONY: install test lint run demo clean
install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	pytest

lint:
	ruff check .

run:
	uvicorn cyberagent_x.api:app --reload

demo:
	cyberagent-x ingest --project cyberagent-demo --format semgrep --input examples/semgrep-sample.json --output reports/demo-report.json --database reports/demo.sqlite --authorized

clean:
	rm -f cyberagent_x.db reports/demo.sqlite reports/demo-report.json
