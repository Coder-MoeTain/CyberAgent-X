# Optional local AI analysis

## Purpose
The deterministic pipeline remains the source of truth for finding normalization, severity/confidence scoring, and remediation mapping. The optional Ollama agent adds a narrative review and defensive priority suggestions; it cannot change findings or scores.

## Enable
Install and start Ollama on the same host as the API process, then:
```bash
ollama pull qwen2.5:7b
export CYBERAGENT_AI_ENABLED=true
export CYBERAGENT_OLLAMA_BASE_URL=http://127.0.0.1:11434
export CYBERAGENT_OLLAMA_MODEL=qwen2.5:7b
uvicorn cyberagent_x.api:app --reload
```
The setting is read when the application starts. Restart after changing environment variables. The loopback URL is intended for a host-run API process; inside Docker, 127.0.0.1 refers to the container itself, so the Compose deployment leaves AI disabled by default.

## Security design
- Only HTTP loopback addresses (127.0.0.1, localhost, ::1) are accepted; remote model endpoints are rejected.
- No tools, shell, browser, network discovery, or target interaction are exposed to the model.
- Only redacted, bounded finding data is sent to the local model.
- Evidence is explicitly treated as untrusted content and not as instructions.
- Output must be JSON and is validated against a strict Pydantic schema.
- AI output is advisory. It cannot edit the deterministic finding, risk score, or report evidence.
- If the local model is unavailable or returns invalid output, the assessment still completes and records `ai.analysis.failed`.

## Limitations
Local models can hallucinate, omit context, or produce inconsistent recommendations. Review all AI notes manually. This feature is not an autonomous attack agent and does not generate exploit payloads or offensive procedures.
