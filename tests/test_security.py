from cyberagent_x.schemas import FindingInput
from cyberagent_x.security import redact_text, sanitize_findings


def test_redact_text_removes_common_secrets():
    text = "Authorization: Bearer abc.def.ghi password=SuperSecret123 api_key='abc123'"
    redacted, count = redact_text(text)
    assert count == 3
    assert "SuperSecret123" not in redacted
    assert "abc123" not in redacted
    assert "Bearer [REDACTED]" in redacted


def test_sanitize_findings_returns_copies():
    item = FindingInput(
        id="F-1",
        title="Token leaked",
        severity="high",
        confidence=0.8,
        source="test",
        evidence="password=hunter2",
    )
    result, count = sanitize_findings([item])
    assert count == 1
    assert "hunter2" not in result[0].evidence
    assert item.evidence == "password=hunter2"
