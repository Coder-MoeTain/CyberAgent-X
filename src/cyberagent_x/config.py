"""Application settings."""
import os
from functools import lru_cache
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator


class Settings(BaseModel):
    database_path: str = Field(default="./cyberagent_x.db")
    max_findings: int = Field(default=500, ge=1, le=5000)
    log_level: str = "INFO"
    ai_enabled: bool = False
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:7b"
    ollama_timeout_seconds: float = Field(default=90.0, ge=5.0, le=300.0)

    @field_validator("ollama_base_url")
    @classmethod
    def require_local_ollama(cls, value: str) -> str:
        parsed = urlparse(value)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("Ollama must use an HTTP loopback address; remote model hosts are disabled.")
        return value.rstrip("/")


@lru_cache
def get_settings() -> Settings:
    return Settings(
        database_path=os.getenv("CYBERAGENT_DATABASE_PATH", "./cyberagent_x.db"),
        max_findings=int(os.getenv("CYBERAGENT_MAX_FINDINGS", "500")),
        log_level=os.getenv("CYBERAGENT_LOG_LEVEL", "INFO").upper(),
        ai_enabled=os.getenv("CYBERAGENT_AI_ENABLED", "false").lower() == "true",
        ollama_base_url=os.getenv("CYBERAGENT_OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
        ollama_model=os.getenv("CYBERAGENT_OLLAMA_MODEL", "qwen2.5:7b"),
        ollama_timeout_seconds=float(os.getenv("CYBERAGENT_OLLAMA_TIMEOUT_SECONDS", "90")),
    )
