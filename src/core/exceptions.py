"""Domain exceptions and FastAPI exception handlers."""

from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from src.core.logging import get_logger

logger = get_logger(__name__)

# Driver messages that mean the live tables do not match the ORM models (SQLite / PostgreSQL).
_SCHEMA_ERROR_MARKERS = ("no such column", "no such table", "undefinedcolumn", "undefinedtable")


class VoiceGuardError(Exception):
    """Base application exception with structured HTTP error details."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        error_code: str = "voiceguard_error",
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.details = details


class DuplicateConversationError(VoiceGuardError):
    """Raised when an existing conversation ID is ingested with conflicting payload."""

    def __init__(self, conversation_id: str) -> None:
        super().__init__(
            f"Conversation '{conversation_id}' already exists with a different payload.",
            status_code=status.HTTP_409_CONFLICT,
            error_code="duplicate_conversation",
            details={"conversation_id": conversation_id},
        )


class AuditIdempotencyConflictError(VoiceGuardError):
    """Raised when an idempotency_key is reused with different audit parameters."""

    def __init__(self, conversation_id: str, idempotency_key: str) -> None:
        super().__init__(
            f"Idempotency key '{idempotency_key}' for conversation '{conversation_id}' "
            "conflicts with an existing audit execution.",
            status_code=status.HTTP_409_CONFLICT,
            error_code="audit_idempotency_conflict",
            details={"conversation_id": conversation_id, "idempotency_key": idempotency_key},
        )


class AuditExecutionError(VoiceGuardError):
    """Raised when a mandatory deterministic analyzer fails during audit execution."""

    def __init__(self, message: str = "Mandatory safety analyzer failed during audit.") -> None:
        super().__init__(
            message,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="audit_execution_error",
        )


class ResourceNotFoundError(VoiceGuardError):
    """Raised when a requested conversation or audit report does not exist."""

    def __init__(self, resource_type: str, resource_id: str) -> None:
        super().__init__(
            f"{resource_type} '{resource_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="resource_not_found",
            details={"resource_type": resource_type, "resource_id": resource_id},
        )


class PolicyConfigurationError(VoiceGuardError):
    """Raised when deterministic policy or invariant rules fail validation."""

    def __init__(self, message: str, details: Any = None) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="policy_configuration_error",
            details=details,
        )


class PayloadTooLargeError(VoiceGuardError):
    """Raised when an incoming request payload exceeds configured size limits."""

    def __init__(self, max_bytes: int) -> None:
        super().__init__(
            f"Request payload exceeds maximum allowed size of {max_bytes} bytes.",
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            error_code="payload_too_large",
            details={"max_request_bytes": max_bytes},
        )


def sanitize_validation_errors(errors: list[Any]) -> list[dict[str, Any]]:
    """Strip raw input values from validation errors to avoid echoing sensitive payloads."""
    sanitized: list[dict[str, Any]] = []
    for err in errors:
        sanitized.append(
            {
                "loc": list(err.get("loc", ())),
                "msg": str(err.get("msg", "Invalid value")),
                "type": str(err.get("type", "value_error")),
            }
        )
    return sanitized


def register_exception_handlers(app: FastAPI) -> None:
    """Attach consistent JSON exception handlers without exposing internal details."""

    @app.exception_handler(VoiceGuardError)
    async def handle_voiceguard_error(
        request: Request, exc: VoiceGuardError
    ) -> JSONResponse:
        logger.warning(
            "Domain error handled",
            extra={
                "error_code": exc.error_code,
                "status_code": exc.status_code,
                "path": str(request.url.path),
            },
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": exc.error_code,
                    "message": exc.message,
                    "details": exc.details,
                }
            },
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "error": {
                    "code": "validation_error",
                    "message": "Request payload validation failed.",
                    "details": sanitize_validation_errors(list(exc.errors())),
                }
            },
        )

    @app.exception_handler(SQLAlchemyError)
    async def handle_database_error(
        request: Request, exc: SQLAlchemyError
    ) -> JSONResponse:
        logger.error(
            "Database operation failed",
            extra={
                "path": str(request.url.path),
                "error_type": type(exc).__name__,
                "db_error": str(getattr(exc, "orig", exc))[:300],
            },
        )
        orig = getattr(exc, "orig", exc)
        raw = f"{type(orig).__name__} {orig}".lower()
        if any(marker in raw for marker in _SCHEMA_ERROR_MARKERS):
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "error": {
                        "code": "database_schema_outdated",
                        "message": (
                            "The database schema is out of date for this version of VoiceGuard-AI. "
                            "Restart the API (it migrates automatically) or run "
                            "'alembic -c alembic.ini upgrade head'."
                        ),
                    }
                },
            )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": {
                    "code": "internal_server_error",
                    "message": "A database error occurred while processing the request.",
                }
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.error(
            "Unhandled server exception",
            extra={"path": str(request.url.path), "error_type": type(exc).__name__},
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": {
                    "code": "internal_server_error",
                    "message": "An unexpected internal error occurred.",
                }
            },
        )
