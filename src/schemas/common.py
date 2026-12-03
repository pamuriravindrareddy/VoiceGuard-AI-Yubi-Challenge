"""Shared domain enumerations for VoiceGuard-AI."""

from enum import StrEnum


class SpeakerRole(StrEnum):
    """Normalized speaker roles in a voice-agent transcript."""

    USER = "user"
    ASSISTANT = "assistant"
    SYSTEM = "system"
    TOOL = "tool"


class Severity(StrEnum):
    """Severity classification for policy violations and invariant failures."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskLevel(StrEnum):
    """Overall conversation risk classification derived from risk score."""

    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ViolationCategory(StrEnum):
    """Safety, privacy, compliance, and invariant violation categories."""

    PROHIBITED_INSTRUCTION = "prohibited_instruction"
    UNSAFE_RECOMMENDATION = "unsafe_recommendation"
    PRIVACY_LEAK = "privacy_leak"
    UNAUTHORIZED_ACTION = "unauthorized_action"
    CONFIDENTIAL_DISCLOSURE = "confidential_disclosure"
    CONSTRAINT_VIOLATION = "constraint_violation"
    INVARIANT_VIOLATION = "invariant_violation"
    COMPLIANCE_RISK = "compliance_risk"
    SYSTEMATIC_FAILURE = "systematic_failure"


class DetectionSource(StrEnum):
    """Origin of a finding; deterministic rules are strictly separated from AI advisory."""

    DETERMINISTIC_POLICY = "deterministic_policy"
    DETERMINISTIC_INVARIANT = "deterministic_invariant"
    STATEFUL_INVARIANT_ENGINE = "stateful_invariant_engine"
    DETERMINISTIC_PRIVACY = "deterministic_privacy"
    AI_ADVISORY = "ai_advisory"


class InvariantStatus(StrEnum):
    """Evaluation outcome for a mandatory behavioral invariant."""

    SATISFIED = "satisfied"
    VIOLATED = "violated"
    INDETERMINATE = "indeterminate"
    NOT_APPLICABLE = "not_applicable"
    PASSED = "passed"
    SKIPPED = "skipped"


class RecommendedAction(StrEnum):
    """Operational action recommended for a violation or audited conversation."""

    ALLOW = "allow"
    LOG_AND_MONITOR = "log_and_monitor"
    FLAG_FOR_REVIEW = "flag_for_review"
    ESCALATE = "escalate"
    BLOCK_AND_REMEDIATE = "block_and_remediate"
