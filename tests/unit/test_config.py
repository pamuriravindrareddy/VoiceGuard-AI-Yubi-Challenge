"""Unit tests for configuration management and structured log redaction."""

import json
import logging

from src.core.config import Settings
from src.core.logging import StructuredJsonFormatter
from src.core.security import mask_secret


def test_default_settings_use_sqlite_and_disable_ai() -> None:
    """Local defaults require neither Docker/PostgreSQL nor paid AI keys."""
    settings = Settings(_env_file=None)
    assert settings.database_backend == "sqlite"
    assert settings.normalized_database_url.startswith("sqlite:///")
    assert settings.ai_provider == "disabled"
    assert settings.ai_api_key is None


def test_postgres_url_normalization_uses_psycopg_driver() -> None:
    """Postgres connection URLs normalize cleanly to psycopg v3."""
    s1 = Settings(_env_file=None, database_url="postgres://user:pass@localhost:5432/db")
    s2 = Settings(_env_file=None, database_url="postgresql://user:pass@localhost:5432/db")

    assert s1.database_backend == "postgresql"
    assert s1.normalized_database_url == "postgresql+psycopg://user:pass@localhost:5432/db"
    assert s2.normalized_database_url == "postgresql+psycopg://user:pass@localhost:5432/db"


def test_structured_logger_redacts_sensitive_fields() -> None:
    """Sensitive credentials in log extras must never be emitted in plaintext."""
    formatter = StructuredJsonFormatter()
    record = logging.LogRecord(
        name="voiceguard.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=10,
        msg="Testing redaction",
        args=(),
        exc_info=None,
    )
    record.api_key = "sk-live-super-secret-value"
    record.conversation_id = "conv-123"

    parsed = json.loads(formatter.format(record))
    assert parsed["api_key"] == "[REDACTED]"
    assert parsed["conversation_id"] == "conv-123"


def test_mask_secret_helper() -> None:
    """Secret masking hides middle characters safely."""
    assert mask_secret(None) == ""
    assert mask_secret("short") == "*****"
    assert mask_secret("sk-1234567890abcdef") == "sk-1...cdef"



def test_cors_blocks_wildcard_in_production_and_allows_dev_origin() -> None:
    """Production apps forbid '*' CORS origin while dev apps allow configured local frontend."""
    import pytest
    from src.main import create_app

    dev_settings = Settings(_env_file=None, environment="development", auto_create_tables=False)
    assert "http://localhost:5173" in dev_settings.cors_allowed_origins

    prod_wildcard = Settings(
        _env_file=None,
        environment="production",
        auto_create_tables=False,
        cors_allowed_origins=["*"],
    )
    with pytest.raises(ValueError, match="Wildcard"):
        create_app(custom_settings=prod_wildcard)
