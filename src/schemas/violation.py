"""Schemas for deterministic violations, invariant evaluations, and AI advisory findings."""

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from src.schemas.common import (
    DetectionSource,
    InvariantStatus,
    RecommendedAction,
    Severity,
    ViolationCategory,
)

_DETERMINISTIC_SOURCES = frozenset(
    {
        DetectionSource.DETERMINISTIC_POLICY,
        DetectionSource.DETERMINISTIC_INVARIANT,
        DetectionSource.STATEFUL_INVARIANT_ENGINE,
        DetectionSource.DETERMINISTIC_PRIVACY,
    }
)


class ViolationEvidence(BaseModel):
    """Exact transcript evidence supporting a finding."""

    matched_text: str = Field(..., min_length=1)
    start_char: int | None = Field(default=None, ge=0)
    end_char: int | None = Field(default=None, ge=0)
    context_snippet: str | None = None
    rule_id: str | None = None
    invariant_id: str | None = None


class ViolationFinding(BaseModel):
    """Verified deterministic safety, policy, privacy, or invariant violation."""

    violation_id: str = Field(..., min_length=1)
    rule_id: str = Field(..., min_length=1)
    rule_name: str = Field(..., min_length=1)
    message_id: str = Field(..., min_length=1)
    turn_index: int = Field(..., ge=0)
    category: ViolationCategory
    severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence: ViolationEvidence
    explanation: str = Field(..., min_length=1)
    recommended_action: RecommendedAction
    source: DetectionSource

    @field_validator("source")
    @classmethod
    def ensure_deterministic_source(cls, value: DetectionSource) -> DetectionSource:
        """Prevent AI advisory predictions from masquerading as verified violations."""
        if value not in _DETERMINISTIC_SOURCES:
            raise ValueError(
                "ViolationFinding must originate from a deterministic analyzer; "
                "use AIAdvisoryFinding for AI-assisted predictions."
            )
        return value


class InvariantEvaluationResult(BaseModel):
    """Result of checking a mandatory behavioral invariant across a conversation."""

    result_id: str | None = None
    conversation_id: str | None = None
    invariant_id: str = Field(..., min_length=1)
    invariant_name: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    status: InvariantStatus
    severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0)
    violated_message_ids: list[str] = Field(default_factory=list)
    source_message_ids: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    evidence: list[ViolationEvidence] = Field(default_factory=list)
    explanation: str = Field(..., min_length=1)
    recommended_action: RecommendedAction
    claim_verification_status: str | None = None
    actual_operation_outcome: str | None = None
    analysis_reference: str | None = None
    source: DetectionSource = DetectionSource.STATEFUL_INVARIANT_ENGINE


class AIAdvisoryFinding(BaseModel):
    """Optional AI-assisted semantic assessment; never treated as a verified violation."""

    advisory_id: str = Field(..., min_length=1)
    provider: str = Field(..., min_length=1)
    message_id: str | None = None
    suggested_category: ViolationCategory | None = None
    suggested_severity: Severity | None = None
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence_excerpt: str | None = None
    explanation: str = Field(..., min_length=1)
    source: Literal[DetectionSource.AI_ADVISORY] = DetectionSource.AI_ADVISORY
    is_verified_violation: Literal[False] = False
