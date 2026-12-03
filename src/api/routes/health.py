"""Health and readiness endpoints verifying application and database status."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from src.core.config import Settings, get_settings
from src.database.connection import check_database_health, get_db
from src.schemas.audit import HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse)
def health_check(
    response: Response,
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> HealthResponse:
    """Report service health, active database backend, and AI provider mode."""
    db_ok = check_database_health(db)
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return HealthResponse(
        status="ok" if db_ok else "degraded",
        app_name=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        database_status="ok" if db_ok else "unavailable",
        database_backend=settings.database_backend,
        ai_provider=settings.ai_provider,
        timestamp=datetime.now(timezone.utc),
    )
