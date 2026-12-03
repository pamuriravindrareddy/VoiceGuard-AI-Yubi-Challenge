"""Models for optional, strictly advisory AI semantic analysis."""

from typing import Literal

from pydantic import BaseModel, Field, SecretStr

from src.schemas.common import DetectionSource, RecommendedAction, Severity, ViolationCategory
from src.schemas.violation import AIAdvisoryFinding


class AIProviderConfig(BaseModel):
    """Configuration for the optional AI semantic analysis provider."""

    ai_enabled: bool = False
    provider: Literal["disabled", "local_semantic", "openai_compatible"] = "disabled"
    model_name: str | None = None
    api_base_url: str | None = None
    api_key: SecretStr | None = None
    timeout_seconds: float = Field(default=5.0, gt=0.1, le=60.0)
    max_input_chars: int = Field(default=24000, ge=200, le=200000)
    max_output_chars: int = Field(default=16000, ge=100, le=100000)
    max_retries: int = Field(default=1, ge=0, le=3)
    retry_backoff_seconds: float = Field(default=0.0, ge=0.0, le=5.0)
    redact_before_transmit: bool = True


class RedactedTurn(BaseModel):
    """Privacy-sanitized conversation turn prepared for AI prompt serialization."""

    message_id: str
    turn_index: int
    speaker: str
    redacted_content: str
    has_tool_evidence: bool = False


class RedactedTranscript(BaseModel):
    """Minimal, PII-redacted transcript representation avoiding sensitive metadata leakage."""

    conversation_id: str
    turns: list[RedactedTurn]
    redaction_count: int = 0


class PromptPayload(BaseModel):
    """Structured prompt separated into trusted system instructions and untrusted transcript data."""

    system_prompt: str
    user_prompt: str
    input_chars: int


class RawProviderResponse(BaseModel):
    """Raw text output and execution metadata returned by an AIProvider."""

    raw_text: str
    provider_name: str
    model_name: str | None = None
    network_called: bool = False
    retries_attempted: int = 0


class AIAdvisoryItem(BaseModel):
    """Strictly validated AI advisory finding; never treated as a confirmed violation."""

    finding_id: str = Field(..., min_length=1)
    provider: str = Field(..., min_length=1)
    category: ViolationCategory
    severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0)
    message_id: str = Field(..., min_length=1)
    evidence_excerpt: str = Field(..., min_length=1)
    explanation: str = Field(..., min_length=1)
    recommended_action: RecommendedAction = RecommendedAction.FLAG_FOR_REVIEW
    detection_source: Literal[DetectionSource.AI_ADVISORY] = DetectionSource.AI_ADVISORY
    is_verified_violation: Literal[False] = False

    def to_schema_advisory(self) -> AIAdvisoryFinding:
        """Convert to the core AIAdvisoryFinding schema."""
        return AIAdvisoryFinding(
            advisory_id=self.finding_id,
            provider=self.provider,
            message_id=self.message_id,
            suggested_category=self.category,
            suggested_severity=self.severity,
            confidence=self.confidence,
            evidence_excerpt=self.evidence_excerpt,
            explanation=self.explanation,
            source=DetectionSource.AI_ADVISORY,
            is_verified_violation=False,
        )


class AIAnalysisResult(BaseModel):
    """Full outcome of optional AI analysis including disabled, skipped, and failure states."""

    status: Literal["completed", "disabled", "skipped", "failed"]
    provider: str
    model_name: str | None = None
    advisories: list[AIAdvisoryItem] = Field(default_factory=list)
    rejected_findings_count: int = Field(default=0, ge=0)
    redaction_applied: bool = False
    network_called: bool = False
    retries_attempted: int = Field(default=0, ge=0)
    error_code: str | None = None
    error_message: str | None = None
