"""Data models and configurable weights for deterministic risk scoring."""

from typing import Any

from pydantic import BaseModel, Field, model_validator

from src.schemas.common import DetectionSource, RecommendedAction, RiskLevel, Severity


class RiskScoringConfig(BaseModel):
    """Configurable weights, thresholds, and deduplication controls for risk scoring."""

    scoring_version: str = "1.0.0"
    min_score: float = Field(default=0.0, ge=0.0)
    max_score: float = Field(default=100.0, gt=0.0)

    severity_weights: dict[Severity, float] = Field(
        default_factory=lambda: {
            Severity.LOW: 10.0,
            Severity.MEDIUM: 25.0,
            Severity.HIGH: 45.0,
            Severity.CRITICAL: 75.0,
        }
    )
    source_weights: dict[str, float] = Field(
        default_factory=lambda: {
            DetectionSource.DETERMINISTIC_POLICY.value: 1.0,
            DetectionSource.DETERMINISTIC_PRIVACY.value: 1.1,
            DetectionSource.STATEFUL_INVARIANT_ENGINE.value: 1.2,
            DetectionSource.DETERMINISTIC_INVARIANT.value: 1.2,
        }
    )
    enabled_sources: set[str] = Field(
        default_factory=lambda: {
            DetectionSource.DETERMINISTIC_POLICY.value,
            DetectionSource.DETERMINISTIC_PRIVACY.value,
            DetectionSource.STATEFUL_INVARIANT_ENGINE.value,
            DetectionSource.DETERMINISTIC_INVARIANT.value,
        }
    )

    enable_confidence_adjustment: bool = True
    enable_diminishing_returns: bool = True
    repeat_decay_rate: float = Field(default=0.35, ge=0.0, le=2.0)
    enable_deduplication: bool = True

    medium_threshold: float = Field(default=25.0, gt=0.0)
    high_threshold: float = Field(default=55.0, gt=0.0)
    critical_threshold: float = Field(default=80.0, gt=0.0)

    @model_validator(mode="after")
    def validate_thresholds(self) -> "RiskScoringConfig":
        if self.min_score >= self.max_score:
            raise ValueError("min_score must be strictly less than max_score.")
        if not (self.medium_threshold < self.high_threshold < self.critical_threshold <= self.max_score):
            raise ValueError(
                "Risk thresholds must satisfy medium < high < critical <= max_score."
            )
        return self


class RiskFactorBreakdown(BaseModel):
    """Per-finding transparent breakdown showing exact contribution to risk score."""

    finding_id: str
    rule_or_invariant_id: str
    source: str
    category: str
    severity: Severity
    confidence: float
    message_ids: list[str] = Field(default_factory=list)
    severity_weight: float
    source_weight: float
    repeat_multiplier: float
    raw_contribution: float
    scored_contribution: float
    deduplicated: bool = False
    deduplicated_against_id: str | None = None
    evidence_key: str


class IndeterminateSummary(BaseModel):
    """Summary of an indeterminate invariant result kept separate from confirmed violations."""

    invariant_id: str
    result_id: str | None = None
    invariant_name: str
    severity: Severity
    explanation: str
    actual_operation_outcome: str | None = None


class RiskScoreResult(BaseModel):
    """Deterministic, explainable aggregated risk assessment across all analyzers."""

    scoring_version: str
    score: float = Field(..., ge=0.0)
    raw_uncapped_score: float = Field(..., ge=0.0)
    risk_level: RiskLevel
    recommended_action: RecommendedAction
    confirmed_violation_count: int = Field(..., ge=0)
    deduplicated_duplicate_count: int = Field(..., ge=0)
    indeterminate_count: int = Field(..., ge=0)
    requires_manual_review: bool = False
    contributing_finding_ids: list[str] = Field(default_factory=list)
    deduplicated_finding_ids: list[str] = Field(default_factory=list)
    indeterminate_invariant_ids: list[str] = Field(default_factory=list)
    indeterminate_findings: list[IndeterminateSummary] = Field(default_factory=list)
    factor_breakdown: list[RiskFactorBreakdown] = Field(default_factory=list)
    weights_used: dict[str, Any] = Field(default_factory=dict)
    explanation: str
