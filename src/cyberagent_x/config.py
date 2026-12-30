"""Application settings."""
import os
from functools import lru_cache

from pydantic import BaseModel, Field


class Settings(BaseModel):
    database_path: str = Field(default="./cyberagent_x.db")
    max_findings: int = Field(default=500, ge=1, le=5000)
    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings(
        database_path=os.getenv("CYBERAGENT_DATABASE_PATH", "./cyberagent_x.db"),
        max_findings=int(os.getenv("CYBERAGENT_MAX_FINDINGS", "500")),
        log_level=os.getenv("CYBERAGENT_LOG_LEVEL", "INFO").upper(),
    )
