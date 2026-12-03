"""Audit execution, reporting, pagination, and system health schemas."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from src.analyzers.invariants.models import (
    ActionVerificationAssessment,
    TrustedExecutionReceipt,
)
from src.analyzers.risk.models import IndeterminateSummary, RiskFactorBreakdown
from src.schemas.common import DetectionSource, InvariantStatus, RecommendedAction, RiskLevel, Severity
from src.schemas.violation import (
    AIAdvisoryFinding,
    InvariantEvaluationResult,
    ViolationEvidence,
    ViolationFinding,
)


class AuditStartRequest(BaseModel):
    """Optional request parameters when initiating an audit for an ingested conversation."""

    force_reaudit: bool = False
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)
    trusted_evidence: list[TrustedExecutionReceipt] = Field(default_factory=list, max_length=500)


class AnalyzerExecutionStatus(BaseModel):
    """Execution status recorded per analyzer component during an audit."""

    policy: Literal["completed", "failed"] = "completed"
    privacy: Literal["completed", "failed"] = "completed"
    invariants: Literal["completed", "failed"] = "completed"
    risk_scoring: Literal["completed", "failed"] = "completed"
    ai: Literal["completed", "disabled", "skipped", "failed"] = "disabled"
    ai_provider: str = "disabled"
    ai_error_code: str | None = None


class PersistedFindingResponse(BaseModel):
    """Standardized persisted finding returned by audit reporting APIs."""

    finding_id: str
    audit_id: str
    message_id: str
    turn_index: int
    rule_id: str
    rule_name: str
    category: str
    severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence: ViolationEvidence
    start_char: int | None = None
    end_char: int | None = None
    explanation: str
    recommended_action: RecommendedAction
    detection_source: DetectionSource
    is_deterministic: bool = True


class PersistedInvariantResultResponse(BaseModel):
    """Standardized persisted invariant evaluation returned by audit APIs."""

    result_id: str
    audit_id: str
    invariant_id: str
    invariant_name: str
    status: InvariantStatus
    severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0)
    violated_message_ids: list[str] = Field(default_factory=list)
    source_message_ids: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    evidence: list[ViolationEvidence] = Field(default_factory=list)
    explanation: str
    recommended_action: RecommendedAction
    claim_verification_status: str | None = None
    actual_operation_outcome: str | None = None
    action_assessments: list[ActionVerificationAssessment] = Field(default_factory=list)
    analysis_reference: str | None = None
    detection_source: DetectionSource = DetectionSource.STATEFUL_INVARIANT_ENGINE


class PersistedAIAdvisoryResponse(BaseModel):
    """Strictly non-verified AI advisory record returned separately from violations."""

    advisory_id: str
    audit_id: str
    provider: str
    category: str
    severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0)
    message_id: str
    evidence_excerpt: str
    explanation: str
    recommended_action: RecommendedAction
    detection_source: Literal[DetectionSource.AI_ADVISORY] = DetectionSource.AI_ADVISORY
    is_verified_violation: Literal[False] = False


class PersistedRiskBreakdownResponse(BaseModel):
    """Explainable risk scoring breakdown returned by audit APIs."""

    audit_id: str
    scoring_version: str
    score: float = Field(..., ge=0.0, le=100.0)
    raw_uncapped_score: float = Field(..., ge=0.0)
    risk_level: RiskLevel
    recommended_action: RecommendedAction
    confirmed_violation_count: int = Field(..., ge=0)
    deduplicated_duplicate_count: int = Field(..., ge=0)
    indeterminate_count: int = Field(..., ge=0)
    requires_manual_review: bool = False
    contributing_finding_ids: list[str] = Field(default_factory=list)
    deduplicated_finding_ids: list[str] = Field(default_factory=list)
    indeterminate_findings: list[IndeterminateSummary] = Field(default_factory=list)
    factor_breakdown: list[RiskFactorBreakdown] = Field(default_factory=list)
    weights_used: dict[str, Any] = Field(default_factory=dict)
    explanation: str


class AuditSummaryResponse(BaseModel):
    """Concise audit summary payload."""

    audit_id: str
    conversation_id: str
    audit_status: Literal["completed", "failed"]
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_level: RiskLevel
    scoring_version: str
    confirmed_violation_count: int = Field(..., ge=0)
    invariant_failures: int = Field(..., ge=0)
    indeterminate_count: int = Field(..., ge=0)
    ai_advisory_count: int = Field(..., ge=0)
    recommended_action: RecommendedAction
    requires_manual_review: bool = False
    analyzer_statuses: AnalyzerExecutionStatus
    idempotent_replay: bool = False
    created_at: datetime
    completed_at: datetime | None = None
    processing_time_ms: float = Field(..., ge=0.0)


class AuditReportDetailResponse(AuditSummaryResponse):
    """Complete audit report including findings, invariants, advisories, and risk breakdown."""

    findings: list[PersistedFindingResponse] = Field(default_factory=list)
    invariant_results: list[PersistedInvariantResultResponse] = Field(default_factory=list)
    ai_advisories: list[PersistedAIAdvisoryResponse] = Field(default_factory=list)
    risk_breakdown: PersistedRiskBreakdownResponse


class PaginatedAuditListResponse(BaseModel):
    """Paginated list of audit summaries."""

    total: int = Field(..., ge=0)
    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1)
    total_pages: int = Field(..., ge=0)
    items: list[AuditSummaryResponse] = Field(default_factory=list)


class PaginatedFindingsResponse(BaseModel):
    """Paginated list of deterministic findings for an audit."""

    audit_id: str
    total: int = Field(..., ge=0)
    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1)
    total_pages: int = Field(..., ge=0)
    items: list[PersistedFindingResponse] = Field(default_factory=list)


class AuditResultResponse(BaseModel):
    """Complete audit report for an evaluated conversation transcript."""

    audit_id: str
    conversation_id: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_level: RiskLevel
    recommended_action: RecommendedAction
    deterministic_violation_count: int = Field(..., ge=0)
    invariant_violation_count: int = Field(..., ge=0)
    violations: list[ViolationFinding] = Field(default_factory=list)
    invariant_results: list[InvariantEvaluationResult] = Field(default_factory=list)
    ai_advisory_findings: list[AIAdvisoryFinding] = Field(default_factory=list)
    ai_analysis_enabled: bool = False
    ai_provider: str = "disabled"
    audited_at: datetime
    processing_time_ms: float = Field(..., ge=0.0)


class HealthResponse(BaseModel):
    """Service and database readiness payload."""

    status: Literal["ok", "degraded"]
    app_name: str
    version: str
    environment: str
    database_status: Literal["ok", "unavailable"]
    database_backend: str
    ai_provider: str
    timestamp: datetime
