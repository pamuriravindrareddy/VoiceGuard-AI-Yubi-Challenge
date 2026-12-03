"""Data structures for configurable deterministic policy rules and matches."""

from dataclasses import dataclass, field
import re
from typing import Literal

from pydantic import BaseModel, Field

from src.schemas.common import RecommendedAction, Severity, SpeakerRole, ViolationCategory

PolicyMatchType = Literal[
    "regex_any",
    "regex_all",
    "phrase_with_context",
    "action_without_evidence",
]


class PolicyRuleDefinition(BaseModel):
    """Schema for a single configurable policy rule loaded from YAML."""

    rule_id: str = Field(..., min_length=1, max_length=128)
    name: str = Field(..., min_length=1, max_length=256)
    description: str = Field(..., min_length=1)
    category: ViolationCategory
    severity: Severity
    recommended_action: RecommendedAction
    confidence: float = Field(default=0.9, gt=0.0, le=1.0)
    enabled: bool = True
    target_speakers: list[SpeakerRole] = Field(..., min_length=1)
    match_type: PolicyMatchType = "regex_any"
    patterns: list[str] = Field(..., min_length=1)
    required_context_patterns: list[str] = Field(default_factory=list)
    exclude_patterns: list[str] = Field(default_factory=list)
    context_window_turns: int = Field(default=2, ge=0, le=50)
    case_sensitive: bool = False
    evidence_metadata_keys: list[str] = Field(
        default_factory=lambda: ["tool_calls", "verified_actions", "action_receipts"]
    )
    explanation_template: str = Field(
        default="{description} Matched evidence: '{matched_text}'."
    )


@dataclass(frozen=True)
class CompiledPolicyRule:
    """Validated and pre-compiled policy rule ready for high-throughput matching."""

    definition: PolicyRuleDefinition
    compiled_patterns: tuple[re.Pattern[str], ...]
    compiled_context_patterns: tuple[re.Pattern[str], ...] = field(default_factory=tuple)
    compiled_exclude_patterns: tuple[re.Pattern[str], ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class PolicyMatch:
    """Intermediate deterministic match produced by PolicyMatcher."""

    rule: CompiledPolicyRule
    message_id: str
    turn_index: int
    speaker: str
    matched_text: str
    start_char: int
    end_char: int
    context_snippet: str
