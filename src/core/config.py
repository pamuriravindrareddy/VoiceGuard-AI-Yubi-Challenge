"""Application settings managed via environment variables and .env files."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, computed_field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for VoiceGuard-AI."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "VoiceGuard-AI"
    app_version: str = "0.1.0"
    environment: Literal["development", "test", "production"] = "development"
    debug: bool = False
    log_level: str = "INFO"
    api_prefix: str = "/api/v1"

    # Database: SQLite default for local development; PostgreSQL for production.
    database_url: str = "sqlite:///./voiceguard.db"
    database_echo: bool = False
    auto_create_tables: bool = True
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=20, ge=0, le=200)

    # Policy & invariant definitions
    policy_config_path: str = "configs/policies.yaml"

    # Optional AI-assisted semantic analyzer (strictly advisory, off by default)
    ai_enabled: bool = False
    ai_provider: Literal["disabled", "local_semantic", "openai_compatible"] = "disabled"
    ai_api_key: SecretStr | None = None
    ai_api_base_url: str | None = None
    ai_model_name: str | None = None
    ai_timeout_seconds: float = Field(default=5.0, gt=0.1, le=60.0)
    ai_max_input_chars: int = Field(default=24000, ge=500, le=200000)
    ai_max_output_chars: int = Field(default=16000, ge=256, le=100000)
    ai_max_retries: int = Field(default=1, ge=0, le=3)

    # Optional API authentication for protected deployments
    api_key_header: str = "X-API-Key"
    audit_api_key: SecretStr | None = None

    # CORS configuration (restricted by default to local dev frontend origin; never wildcard in production)
    cors_allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )

    @field_validator("cors_allowed_origins")
    @classmethod
    def validate_cors_origins(cls, value: list[str]) -> list[str]:
        cleaned = [origin.strip().rstrip("/") for origin in value if origin.strip()]
        return cleaned

    # Ingestion & workload safeguards
    max_request_bytes: int = Field(default=5 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    max_batch_size: int = Field(default=500, ge=1, le=5000)
    max_messages_per_conversation: int = Field(default=500, ge=1, le=5000)
    max_message_chars: int = Field(default=32768, ge=100, le=200000)
    max_metadata_bytes: int = Field(default=16384, ge=256, le=262144)
    max_metadata_depth: int = Field(default=5, ge=1, le=20)

    @computed_field
    @property
    def normalized_database_url(self) -> str:
        """Normalize postgres:// or postgresql:// URLs to use psycopg v3 driver."""
        url = self.database_url.strip()
        if url.startswith("postgres://"):
            return "postgresql+psycopg://" + url[len("postgres://") :]
        if url.startswith("postgresql://"):
            return "postgresql+psycopg://" + url[len("postgresql://") :]
        return url

    @computed_field
    @property
    def database_backend(self) -> Literal["sqlite", "postgresql", "other"]:
        """Identify the configured SQL backend."""
        url = self.normalized_database_url.lower()
        if url.startswith("sqlite"):
            return "sqlite"
        if url.startswith("postgresql"):
            return "postgresql"
        return "other"


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
