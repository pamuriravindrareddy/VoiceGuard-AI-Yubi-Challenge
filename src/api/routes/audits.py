"""Audit execution and reporting REST endpoints under /api/v1/audits."""

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Body, Depends, Query, Response, status
from sqlalchemy.orm import Session

from src.core.config import Settings, get_settings
from src.core.security import verify_api_key
from src.database.connection import get_db
from src.schemas.audit import (
    AuditReportDetailResponse,
    AuditStartRequest,
    AuditSummaryResponse,
    PaginatedAuditListResponse,
    PaginatedFindingsResponse,
    PersistedAIAdvisoryResponse,
    PersistedInvariantResultResponse,
    PersistedRiskBreakdownResponse,
)
from src.schemas.common import DetectionSource, InvariantStatus, RiskLevel, Severity, ViolationCategory
from src.services.audit_service import AuditService

router = APIRouter(
    prefix="/audits",
    tags=["Audits"],
    dependencies=[Depends(verify_api_key)],
)

_audit_service = AuditService()


@router.get(
    "",
    response_model=PaginatedAuditListResponse,
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Paginated list of audit summaries"},
        422: {"description": "Invalid pagination or filter parameters"},
    },
)
def list_audits(
    risk_level: RiskLevel | None = Query(default=None),
    audit_status: Literal["completed", "failed"] | None = Query(default=None),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    min_risk_score: float | None = Query(default=None, ge=0.0, le=100.0),
    max_risk_score: float | None = Query(default=None, ge=0.0, le=100.0),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> PaginatedAuditListResponse:
    """List audit reports with optional filtering and pagination."""
    return _audit_service.list_audits(
        db,
        risk_level=risk_level,
        audit_status=audit_status,
        start_date=start_date,
        end_date=end_date,
        min_risk_score=min_risk_score,
        max_risk_score=max_risk_score,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/conversation/{conversation_id}",
    response_model=PaginatedAuditListResponse,
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Audit history for the requested conversation"},
        404: {"description": "Conversation not found"},
        422: {"description": "Invalid pagination parameters"},
    },
)
def get_conversation_audits(
    conversation_id: str,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> PaginatedAuditListResponse:
    """Return paginated audit history for a specific conversation."""
    return _audit_service.get_conversation_audits(
        db,
        conversation_id,
        page=page,
        page_size=page_size,
    )


@router.post(
    "/{conversation_id}",
    response_model=AuditReportDetailResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        200: {"description": "Idempotent replay of an existing completed audit"},
        201: {"description": "New safety audit completed and persisted"},
        404: {"description": "Conversation not found"},
        409: {"description": "Idempotency key conflict with different audit parameters"},
        422: {"description": "Conversation cannot be audited or request invalid"},
        500: {"description": "Mandatory safety analyzer execution failure"},
    },
)
def start_audit(
    conversation_id: str,
    response: Response,
    payload: AuditStartRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuditReportDetailResponse:
    """Run deterministic safety analyzers (and optional AI advisory analysis) and persist results."""
    report, created = _audit_service.start_audit(db, conversation_id, payload, settings)
    response.status_code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
    return report


@router.get(
    "/{audit_id}",
    response_model=AuditReportDetailResponse,
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Complete audit report"},
        404: {"description": "Audit report not found"},
    },
)
def get_audit_report(
    audit_id: str,
    db: Session = Depends(get_db),
) -> AuditReportDetailResponse:
    """Retrieve the complete persisted audit report by audit ID."""
    return _audit_service.get_audit_report(db, audit_id)


@router.get(
    "/{audit_id}/summary",
    response_model=AuditSummaryResponse,
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Concise audit summary"},
        404: {"description": "Audit report not found"},
    },
)
def get_audit_summary(
    audit_id: str,
    db: Session = Depends(get_db),
) -> AuditSummaryResponse:
    """Retrieve a concise summary of a persisted audit."""
    return _audit_service.get_audit_summary(db, audit_id)


@router.get(
    "/{audit_id}/findings",
    response_model=PaginatedFindingsResponse,
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Paginated deterministic findings for the audit"},
        404: {"description": "Audit report not found"},
        422: {"description": "Invalid filter or pagination parameters"},
    },
)
def get_audit_findings(
    audit_id: str,
    severity: Severity | None = Query(default=None),
    category: ViolationCategory | None = Query(default=None),
    source: DetectionSource | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> PaginatedFindingsResponse:
    """List persisted deterministic policy and privacy findings for an audit."""
    return _audit_service.get_audit_findings(
        db,
        audit_id,
        severity=severity,
        category=category,
        source=source,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{audit_id}/invariants",
    response_model=list[PersistedInvariantResultResponse],
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Invariant verification results for the audit"},
        404: {"description": "Audit report not found"},
        422: {"description": "Invalid status filter"},
    },
)
def get_audit_invariants(
    audit_id: str,
    status_filter: InvariantStatus | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
) -> list[PersistedInvariantResultResponse]:
    """List persisted invariant verification results for an audit."""
    return _audit_service.get_audit_invariants(db, audit_id, status_filter=status_filter)


@router.get(
    "/{audit_id}/advisories",
    response_model=list[PersistedAIAdvisoryResponse],
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Non-authoritative AI advisories for the audit"},
        404: {"description": "Audit report not found"},
    },
)
def get_audit_advisories(
    audit_id: str,
    db: Session = Depends(get_db),
) -> list[PersistedAIAdvisoryResponse]:
    """List persisted AI advisory observations separately from deterministic findings."""
    return _audit_service.get_audit_advisories(db, audit_id)


@router.get(
    "/{audit_id}/risk-breakdown",
    response_model=PersistedRiskBreakdownResponse,
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Explainable risk scoring breakdown for the audit"},
        404: {"description": "Audit report not found"},
    },
)
def get_audit_risk_breakdown(
    audit_id: str,
    db: Session = Depends(get_db),
) -> PersistedRiskBreakdownResponse:
    """Retrieve the explainable risk scoring breakdown for an audit."""
    return _audit_service.get_audit_risk_breakdown(db, audit_id)
