"""Minimal FastAPI service configuration example audited by envspec."""

from __future__ import annotations

import os

from fastapi import FastAPI
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(env_prefix="APP_", extra="ignore")

    port: int = 8000
    debug: bool = False
    database_url: str
    secret_key: str


settings = Settings()
LOG_LEVEL = os.getenv("LOG_LEVEL", "info")

app = FastAPI(title="envspec FastAPI example")


@app.get("/health")
def health() -> dict[str, object]:
    """Return service health metadata without exposing secret values."""
    return {
        "status": "ok",
        "port": settings.port,
        "debug": settings.debug,
        "log_level": LOG_LEVEL,
    }
