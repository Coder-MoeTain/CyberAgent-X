import json

import httpx
import pytest

from cyberagent_x.ai import AIAnalysisAgent
from cyberagent_x.config import Settings


class FakeResponse:
    def raise_for_status(self):
        return None

    def json(self):
        return {
            "message": {
                "content": json.dumps({
                    "summary": "One high-priority finding requires manual review.",
                    "review_notes": ["The imported evidence is not proof of exploitability."],
                    "priority_actions": ["Use parameterized SQL queries."],
                })
            }
        }


def test_ai_agent_is_disabled_by_default():
    agent = AIAnalysisAgent(Settings())
    assert agent.analyze([], {}) is None


def test_ai_agent_uses_local_ollama_and_validates_output(monkeypatch):
    calls = {}

    def fake_post(url, json, timeout):
        calls.update({"url": url, "body": json, "timeout": timeout})
        return FakeResponse()

    monkeypatch.setattr(httpx, "post", fake_post)
    settings = Settings(ai_enabled=True, ollama_model="test-model")
    result = AIAnalysisAgent(settings).analyze([], {"high": 1})
    assert result is not None
    assert result.provider == "ollama"
    assert result.model == "test-model"
    assert result.summary.startswith("One high-priority")
    assert calls["url"] == "http://127.0.0.1:11434/api/chat"
    assert calls["body"]["stream"] is False


def test_remote_ollama_host_is_rejected():
    with pytest.raises(ValueError):
        Settings(ai_enabled=True, ollama_base_url="https://example.com")



def test_ai_agent_rejects_non_object_envelope(monkeypatch):
    class InvalidResponse(FakeResponse):
        def json(self):
            return ["not", "an", "object"]

    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: InvalidResponse())
    agent = AIAnalysisAgent(Settings(ai_enabled=True))
    with pytest.raises(TypeError):
        agent.analyze([], {})
