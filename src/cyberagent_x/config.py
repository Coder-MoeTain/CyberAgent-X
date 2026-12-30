"""Application settings and production safety validation."""
import os
from functools import lru_cache
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator, model_validator


class Settings(BaseModel):
    database_path: str = Field(default="./cyberagent_x.db")
    max_findings: int = Field(default=500, ge=1, le=5000)
    log_level: str = "INFO"
    environment: str = "development"
    auth_enabled: bool = False
    api_tokens: dict[str, str] = Field(default_factory=dict)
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

    @model_validator(mode="after")
    def validate_production_auth(self):
        if self.environment == "production":
            if not self.auth_enabled:
                raise ValueError("Production requires CYBERAGENT_AUTH_ENABLED=true.")
            if not {"admin", "analyst", "viewer"}.issubset(self.api_tokens):
                raise ValueError("Production requires distinct admin, analyst, and viewer API tokens.")
            if len(set(self.api_tokens.values())) != len(self.api_tokens):
                raise ValueError("Each production role must use a unique API token.")
            if any(len(token) < 32 for token in self.api_tokens.values()):
                raise ValueError("Production API tokens must contain at least 32 characters.")
        return self


def _parse_tokens(raw: str) -> dict[str, str]:
    tokens = {}
    for item in raw.split(";"):
        if not item.strip():
            continue
        role, separator, token = item.partition("=")
        if not separator or role.strip() not in {"admin", "analyst", "viewer"} or not token.strip():
            raise ValueError("CYBERAGENT_API_TOKENS must use role=token entries separated by semicolons.")
        tokens[role.strip()] = token.strip()
    return tokens


@lru_cache
def get_settings() -> Settings:
    return Settings(
        database_path=os.getenv("CYBERAGENT_DATABASE_PATH", "./cyberagent_x.db"),
        max_findings=int(os.getenv("CYBERAGENT_MAX_FINDINGS", "500")),
        log_level=os.getenv("CYBERAGENT_LOG_LEVEL", "INFO").upper(),
        environment=os.getenv("CYBERAGENT_ENVIRONMENT", "development").lower(),
        auth_enabled=os.getenv("CYBERAGENT_AUTH_ENABLED", "false").lower() == "true",
        api_tokens=_parse_tokens(os.getenv("CYBERAGENT_API_TOKENS", "")),
        ai_enabled=os.getenv("CYBERAGENT_AI_ENABLED", "false").lower() == "true",
        ollama_base_url=os.getenv("CYBERAGENT_OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
        ollama_model=os.getenv("CYBERAGENT_OLLAMA_MODEL", "qwen2.5:7b"),
        ollama_timeout_seconds=float(os.getenv("CYBERAGENT_OLLAMA_TIMEOUT_SECONDS", "90")),
    )
