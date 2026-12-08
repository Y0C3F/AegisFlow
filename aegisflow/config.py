"""Application configuration loaded from environment variables."""

from __future__ import annotations

from pathlib import Path
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data"
EXPORTS_DIR = DATA_DIR / "exports"
FRONTEND_DIR = BASE_DIR / "frontend"


class Settings(BaseSettings):
    """Centralized configuration for AegisFlow."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "AegisFlow"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"

    SECRET_KEY: str = "aegisflow-dev-secret-key-change-in-production-2026"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    DEFAULT_ADMIN_USERNAME: str = "admin"
    DEFAULT_ADMIN_PASSWORD: str = "AegisFlowAdmin!2026"

    DATABASE_URL: str = f"sqlite:///{(DATA_DIR / 'aegisflow.db').as_posix()}"

    MAX_UPLOAD_MB: int = 50
    DATA_RETENTION_DAYS: int = 90
    CORS_ORIGINS: List[str] = [
        "http://localhost:8090",
        "http://127.0.0.1:8090",
        "http://localhost:8095",
        "http://127.0.0.1:8095",
        "http://localhost:8888",
        "http://127.0.0.1:8888",
    ]

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def resolve_sqlite_url(cls, value: str) -> str:
        """Resolve relative SQLite URLs against BASE_DIR."""
        if isinstance(value, str) and value.startswith("sqlite:///./"):
            rel_path = value.removeprefix("sqlite:///./")
            abs_path = (BASE_DIR / rel_path).resolve()
            return f"sqlite:///{abs_path.as_posix()}"
        return value


settings = Settings()
