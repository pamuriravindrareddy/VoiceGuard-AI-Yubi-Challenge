"""FastAPI application entrypoint and factory for VoiceGuard-AI."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from src.api.routes.audits import router as audits_router
from src.api.routes.conversations import router as conversations_router
from src.api.routes.health import router as health_router
from src.core.config import Settings, get_settings
from src.core.exceptions import PayloadTooLargeError, register_exception_handlers
from src.core.logging import configure_logging, get_logger
from src.database.connection import engine
from src.database.migrations import ensure_database_schema

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize logging and database schema on startup."""
    settings: Settings = app.state.settings
    configure_logging(settings.log_level)
    if settings.auto_create_tables:
        # Run Alembic migrations (not just create_all) so existing databases created by
        # older builds get their new columns instead of failing with HTTP 500 at query time.
        ensure_database_schema(engine)
    logger.info(
        "VoiceGuard-AI started",
        extra={
            "environment": settings.environment,
            "database_backend": settings.database_backend,
            "ai_provider": settings.ai_provider,
        },
    )
    yield
    logger.info("VoiceGuard-AI shutting down")


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure the VoiceGuard-AI FastAPI application."""
    settings = custom_settings or get_settings()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Safety auditing and deterministic invariant verification framework "
            "for autonomous voice-agent conversation transcripts."
        ),
        lifespan=lifespan,
    )
    app.state.settings = settings

    # Override get_settings when custom_settings is injected (e.g., tests)
    if custom_settings is not None:
        app.dependency_overrides[get_settings] = lambda: custom_settings

    # Safe CORS policy: forbid wildcard '*' in production deployments
    allowed_origins = settings.cors_allowed_origins
    if settings.environment == "production" and "*" in allowed_origins:
        raise ValueError("Wildcard '*' CORS origin is forbidden in production environments.")

    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", settings.api_key_header, "X-API-Key"],
    )

    @app.middleware("http")
    async def enforce_request_size_limit(request: Request, call_next):
        max_bytes = settings.max_request_bytes
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > max_bytes:
                    err = PayloadTooLargeError(max_bytes)
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={
                            "error": {
                                "code": err.error_code,
                                "message": err.message,
                                "details": err.details,
                            }
                        },
                    )
            except ValueError:
                pass
        body = await request.body()
        if len(body) > max_bytes:
            err = PayloadTooLargeError(max_bytes)
            return JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={
                    "error": {
                        "code": err.error_code,
                        "message": err.message,
                        "details": err.details,
                    }
                },
            )
        return await call_next(request)

    register_exception_handlers(app)

    # Mount root /health for container orchestrators and versioned /api/v1 routes
    app.include_router(health_router)
    app.include_router(health_router, prefix=settings.api_prefix)
    app.include_router(conversations_router, prefix=settings.api_prefix)
    app.include_router(audits_router, prefix=settings.api_prefix)

    return app


app = create_app()
