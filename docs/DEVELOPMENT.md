# Development guide

## Requirements
- Python 3.11 or 3.12
- Git
- Optional Docker

## Local setup
```bash
git clone https://github.com/Coder-MoeTain/CyberAgent-X.git
cd CyberAgent-X
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
uvicorn cyberagent_x.api:app --reload
```

Windows PowerShell activation: `.venv\Scripts\Activate.ps1`.

## Verification
```bash
ruff check .
pytest
```

## API
- `GET /health`
- `POST /api/v1/assessments`
- `GET /api/v1/assessments/{assessment_id}`

Swagger UI: `/docs`.

## Contribution rule
Every feature must include tests, docs, and an explicit safety impact review. Do not mark a milestone complete until the relevant commands have been executed and the result recorded.
