"""Data models for configurable context-validated privacy detection."""

from dataclasses import dataclass, field
from enum import StrEnum
import re
from typing import Literal

from pydantic import BaseModel, Field

from src.schemas.common import RecommendedAction, Severity, ViolationCategory


class PrivacyEntityType(StrEnum):
    """Supported sensitive data categories detected by PrivacyAnalyzer."""

    EMAIL = "email"
    PHONE = "phone"
    PAYMENT_CARD = "payment_card"
    GOVERNMENT_ID = "government_id"
    CREDENTIAL = "credential"


class PrivacyRuleDefinition(BaseModel):
    """Schema for configurable privacy detection rules loaded from YAML."""

    rule_id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=256)
    description: str = Field(..., min_length=1)
    entity_type: PrivacyEntityType
    category: ViolationCategory = ViolationCategory.PRIVACY_LEAK
    severity: Severity
    recommended_action: RecommendedAction
    base_confidence: float = Field(default=0.92, gt=0.0, le=1.0)
    enabled: bool = True
    patterns: list[str] = Field(..., min_length=1)
    required_context_patterns: list[str] = Field(default_factory=list)
    exclude_context_patterns: list[str] = Field(default_factory=list)
    allow_user_echo: bool = True
    requires_luhn: bool = False
    requires_ssn_check: bool = False
    case_sensitive: bool = False


@dataclass(frozen=True)
class CompiledPrivacyRule:
    """Validated and compiled privacy detection rule."""

    definition: PrivacyRuleDefinition
    compiled_patterns: tuple[re.Pattern[str], ...]
    compiled_required_context: tuple[re.Pattern[str], ...] = field(default_factory=tuple)
    compiled_exclude_context: tuple[re.Pattern[str], ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class PrivacyMatch:
    """Validated privacy finding candidate ready for redaction and building."""

    rule: CompiledPrivacyRule
    message_id: str
    turn_index: int
    speaker: str
    entity_type: PrivacyEntityType
    redacted_value: str
    start_char: int
    end_char: int
    redacted_snippet: str
    confidence: float
    disclosure_reason: Literal[
        "unauthorized_assistant_disclosure",
        "forbidden_credential_or_identifier_echo",
        "violated_user_non_disclosure_request",
        "different_identifier_disclosed",
    ]
    explanation: str
