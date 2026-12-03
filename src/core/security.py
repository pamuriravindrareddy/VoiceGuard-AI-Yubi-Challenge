"""Security utilities for API key verification and secret masking."""

import hmac

from fastapi import Depends, HTTPException, Request, status

from src.core.config import Settings, get_settings


def mask_secret(value: str | None, visible_chars: int = 4) -> str:
    """Mask secrets for safe display without exposing credentials."""
    if not value:
        return ""
    if len(value) <= visible_chars * 2:
        return "*" * len(value)
    return f"{value[:visible_chars]}...{value[-visible_chars:]}"


def verify_api_key(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> None:
    """Enforce X-API-Key authentication when AUDIT_API_KEY is configured."""
    if settings.audit_api_key is None:
        return

    expected = settings.audit_api_key.get_secret_value()
    provided = request.headers.get(settings.api_key_header)
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
        )
