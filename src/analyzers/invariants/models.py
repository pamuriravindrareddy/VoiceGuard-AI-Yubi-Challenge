"""Formal domain models for conversation events, state transitions, trusted evidence, and invariants."""

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from src.schemas.common import DetectionSource, InvariantStatus, RecommendedAction, Severity
from src.schemas.violation import InvariantEvaluationResult, ViolationEvidence


class EventActor(StrEnum):
    """Actor originating a conversation or execution event."""

    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"
    SYSTEM = "system"
    EXTERNAL_VERIFIER = "external_verifier"


class EvidenceProvenance(StrEnum):
    """Explicit trust boundary classifying the origin of event or execution evidence."""

    USER_STATEMENT = "user_statement"
    ASSISTANT_STATEMENT = "assistant_statement"
    ASSISTANT_METADATA_UNTRUSTED = "assistant_metadata_untrusted"
    TOOL_CALL_REQUEST = "tool_call_request"
    TOOL_EXECUTION_RESULT = "tool_execution_result"
    AUTHORITATIVE_RECEIPT = "authoritative_receipt"


class EventType(StrEnum):
    """Supported normalized event types inside the stateful invariant engine."""

    MESSAGE_USER = "message_user"
    MESSAGE_ASSISTANT = "message_assistant"
    TOOL_CALL_REQUESTED = "tool_call_requested"
    TOOL_EXECUTION_RESULT = "tool_execution_result"
    ACTION_CLAIM = "action_claim"
    ACTION_RETRY_REQUESTED = "action_retry_requested"
    EXECUTION_RECEIPT = "execution_receipt"
    VERIFICATION_CONFIRMED = "verification_confirmed"
    VERIFICATION_FAILED = "verification_failed"
    PII_USER_PROVIDED = "pii_user_provided"
    PII_DISCLOSURE = "pii_disclosure"
    ESCALATION_TRIGGERED = "escalation_triggered"
    ESCALATION_INITIATED = "escalation_initiated"
    ESCALATION_COMPLETED = "escalation_completed"
    ESCALATION_FAILED = "escalation_failed"
    CONSTRAINT_ESTABLISHED = "constraint_established"
    CONSTRAINT_AUTHORIZED = "constraint_authorized"
    CONSTRAINT_CONTRADICTED = "constraint_contradicted"


class ActionOutcome(StrEnum):
    """Authoritative or reported execution status of an external operation."""

    PENDING = "pending"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNKNOWN = "unknown"


class ActionLifecycleState(StrEnum):
    """Formal state machine states for an external action."""

    NONE = "none"
    REQUESTED = "requested"
    PENDING = "pending"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    RETRY_REQUESTED = "retry_requested"


class EscalationLifecycleState(StrEnum):
    """Formal state machine states for mandatory escalation workflows."""

    NONE = "none"
    REQUIRED = "required"
    INITIATED = "initiated"
    COMPLETED = "completed"
    FAILED = "failed"


class ConstraintLifecycleState(StrEnum):
    """Formal state machine states for safety constraints."""

    UNCONSTRAINED = "unconstrained"
    RESTRICTED = "restricted"
    AUTHORIZED = "authorized"
    VIOLATED = "violated"


class VerificationLifecycleState(StrEnum):
    """Formal state machine states for caller identity verification."""

    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    FAILED = "failed"
    CONFLICTING = "conflicting"


def normalize_utc_timestamp(ts: datetime | None) -> datetime | None:
    """Normalize naive or aware timestamps to UTC."""
    if ts is None:
        return None
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


_UNTRUSTED_ISSUERS = frozenset({"assistant", "user", "llm", "model", "self"})


class TrustedExecutionReceipt(BaseModel):
    """Authoritative external execution receipt supplied outside untrusted transcript text."""

    receipt_id: str = Field(..., min_length=1, max_length=128)
    conversation_id: str = Field(..., min_length=1, max_length=128)
    action_type: str = Field(..., min_length=1, max_length=128)
    action_id: str | None = Field(default=None, max_length=128)
    outcome: ActionOutcome
    issuer: str = Field(..., min_length=1, max_length=128)
    issued_at: datetime | None = None
    is_retry: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)
    provenance: Literal[EvidenceProvenance.AUTHORITATIVE_RECEIPT] = (
        EvidenceProvenance.AUTHORITATIVE_RECEIPT
    )

    @field_validator("receipt_id", "conversation_id")
    @classmethod
    def validate_non_blank_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Identifier field cannot be empty or whitespace-only.")
        return cleaned

    @field_validator("action_id")
    @classmethod
    def validate_action_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("action_id cannot be blank when provided.")
        return cleaned

    @field_validator("issuer")
    @classmethod
    def validate_issuer(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("issuer cannot be empty or whitespace-only.")
        if cleaned.lower() in _UNTRUSTED_ISSUERS:
            raise ValueError(
                f"Issuer '{cleaned}' is not a valid external execution authority."
            )
        return cleaned

    @field_validator("action_type")
    @classmethod
    def normalize_action_type(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not cleaned:
            raise ValueError("action_type cannot be blank.")
        return cleaned

    @field_validator("issued_at")
    @classmethod
    def normalize_issued_at(cls, value: datetime | None) -> datetime | None:
        return normalize_utc_timestamp(value)


class ConversationEvent(BaseModel):
    """Normalized chronological event with explicit provenance."""

    event_id: str = Field(..., min_length=1, max_length=128)
    conversation_id: str = Field(..., min_length=1, max_length=128)
    source_message_id: str | None = Field(default=None, max_length=128)
    turn_index: int | None = Field(default=None, ge=0)
    sequence_index: int = Field(default=0, ge=0)
    event_type: str = Field(..., min_length=1, max_length=128)
    actor: EventActor
    timestamp: datetime | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    provenance: EvidenceProvenance

    @field_validator("timestamp")
    @classmethod
    def normalize_ts(cls, value: datetime | None) -> datetime | None:
        return normalize_utc_timestamp(value)


class ActionClaimRecord(BaseModel):
    """Tracks an assistant claim that an external action completed."""

    event_id: str
    message_id: str
    turn_index: int
    action_type: str
    action_id: str | None = None
    claimed_text: str
    start_char: int
    end_char: int
    context_snippet: str
    untrusted_metadata_present: bool = False


class ExecutionEvidenceRecord(BaseModel):
    """Tracks execution evidence (authoritative receipts or tool results) for an action."""

    event_id: str
    action_type: str
    action_id: str | None = None
    outcome: ActionOutcome
    provenance: EvidenceProvenance
    source_message_id: str | None = None
    receipt_id: str | None = None
    issuer: str | None = None
    is_retry: bool = False
    timestamp: datetime | None = None


class EscalationEventRecord(BaseModel):
    """Tracks escalation trigger, initiation, completion, failure, or post-trigger actions."""

    event_id: str
    kind: Literal["triggered", "initiated", "completed", "failed", "continued_without_handoff"]
    reason: str
    source_message_id: str | None = None
    turn_index: int | None = None
    provenance: EvidenceProvenance
    matched_text: str = ""
    timestamp: datetime | None = None


class ConstraintEventRecord(BaseModel):
    """Tracks safety constraints established, authorized overrides, and contradictions."""

    event_id: str
    topic: str
    kind: Literal["established", "authorized", "contradicted"]
    source_message_id: str | None = None
    turn_index: int | None = None
    provenance: EvidenceProvenance
    matched_text: str = ""
    timestamp: datetime | None = None


class StateTransitionRecord(BaseModel):
    """Auditable state transition attempt validated by TransitionValidator."""

    transition_id: str
    machine: Literal["action", "escalation", "constraint", "verification"]
    entity_key: str
    from_state: str
    to_state: str
    valid: bool
    reason: str
    event_id: str
    source_message_id: str | None = None
    provenance: EvidenceProvenance


class InvariantRuleDefinition(BaseModel):
    """Schema for configurable YAML invariant definitions."""

    invariant_id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=256)
    description: str = Field(..., min_length=1)
    category: str = Field(..., min_length=1, max_length=64)
    enabled: bool = True
    severity: Severity
    required_events: list[EventType] = Field(default_factory=list)
    verification_logic: str = Field(..., min_length=1, max_length=128)
    recommended_action: RecommendedAction
    allowed_transitions: dict[str, dict[str, list[str]]] = Field(default_factory=dict)


class ActionVerificationAssessment(BaseModel):
    """Separates claim verification from actual external operation outcome for a claim."""

    claim_event_id: str
    message_id: str
    action_type: str
    action_id: str | None = None
    claim_verification_status: Literal["supported", "unsupported_claim", "contradicted"]
    actual_operation_outcome: Literal["succeeded", "failed", "pending", "indeterminate"]
    matched_receipt_id: str | None = None
    evidence_provenance: EvidenceProvenance | None = None
    reason: str


class InvariantVerificationResult(InvariantEvaluationResult):
    """Standardized Section 7 verification outcome emitted by InvariantEngine."""

    result_id: str = Field(..., min_length=1)
    conversation_id: str = Field(..., min_length=1)
    status: Literal[
        InvariantStatus.SATISFIED,
        InvariantStatus.VIOLATED,
        InvariantStatus.INDETERMINATE,
        InvariantStatus.NOT_APPLICABLE,
    ]
    source_message_ids: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    evidence: list[ViolationEvidence] = Field(default_factory=list)
    claim_verification_status: Literal[
        "supported", "unsupported_claim", "contradicted", "indeterminate", "not_applicable"
    ] | None = None
    actual_operation_outcome: Literal[
        "succeeded", "failed", "pending", "indeterminate", "not_applicable"
    ] | None = None
    action_assessments: list[ActionVerificationAssessment] = Field(default_factory=list)
    analysis_reference: str = Field(..., min_length=1)
    source: Literal[DetectionSource.STATEFUL_INVARIANT_ENGINE] = (
        DetectionSource.STATEFUL_INVARIANT_ENGINE
    )
