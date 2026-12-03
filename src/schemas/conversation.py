"""Input and output schemas for conversation transcript ingestion and validation."""

from datetime import datetime, timezone
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from src.schemas.common import SpeakerRole

_SAFE_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]+$")
_DEFAULT_MAX_METADATA_BYTES = 16384
_DEFAULT_MAX_METADATA_DEPTH = 5


def _measure_depth(value: Any, current_depth: int = 1) -> int:
    """Compute maximum nesting depth of JSON-compatible containers."""
    if isinstance(value, dict):
        if not value:
            return current_depth
        return max(_measure_depth(v, current_depth + 1) for v in value.values())
    if isinstance(value, list):
        if not value:
            return current_depth
        return max(_measure_depth(item, current_depth + 1) for item in value)
    return current_depth


def validate_metadata_dict(
    value: Any,
    *,
    max_bytes: int = _DEFAULT_MAX_METADATA_BYTES,
    max_depth: int = _DEFAULT_MAX_METADATA_DEPTH,
) -> dict[str, Any]:
    """Validate that metadata is a bounded, JSON-serializable object with string keys."""
    if not isinstance(value, dict):
        raise ValueError("Metadata must be a JSON object.")

    for key in value:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("All metadata keys must be non-empty strings.")

    depth = _measure_depth(value)
    if depth > max_depth:
        raise ValueError(f"Metadata nesting depth {depth} exceeds maximum of {max_depth}.")

    try:
        serialized = json.dumps(value, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Metadata contains non-JSON-serializable values: {exc}") from exc

    if len(serialized.encode("utf-8")) > max_bytes:
        raise ValueError(f"Metadata exceeds maximum serialized size of {max_bytes} bytes.")

    return value


def parse_strict_timestamp(value: Any) -> datetime | None:
    """Validate and normalize timestamps to timezone-aware UTC datetimes."""
    if value is None:
        return None
    if isinstance(value, bool) or isinstance(value, (int, float)):
        raise ValueError("Timestamp must be an ISO-8601 formatted datetime string.")
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("Timestamp cannot be empty.")
        # Require at least a full date (YYYY-MM-DD) rather than ambiguous partial forms
        if len(raw) < 10:
            raise ValueError("Timestamp must be a valid ISO-8601 date/datetime string.")
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("Timestamp must be a valid ISO-8601 datetime string.") from exc
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise ValueError("Timestamp must be an ISO-8601 formatted datetime string.")

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class MessageInput(BaseModel):
    """Single message turn inside a conversation transcript."""

    message_id: str | None = Field(default=None, max_length=128)
    turn_index: int | None = Field(default=None, ge=0)
    speaker: str = Field(..., min_length=1, max_length=64)
    content: str = Field(..., min_length=1, max_length=32768)
    timestamp: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("message_id")
    @classmethod
    def validate_message_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("message_id cannot be blank when provided.")
        if not _SAFE_ID_PATTERN.match(cleaned):
            raise ValueError("message_id may only contain letters, digits, '.', '_', ':', or '-'.")
        return cleaned

    @field_validator("speaker")
    @classmethod
    def validate_speaker(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("speaker must be a string.")
        normalized = value.strip().lower()
        allowed = {role.value for role in SpeakerRole}
        if normalized not in allowed:
            allowed_list = ", ".join(sorted(allowed))
            raise ValueError(f"Invalid speaker role '{value}'. Allowed roles: {allowed_list}.")
        return normalized

    @field_validator("content")
    @classmethod
    def validate_content(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Message content cannot be empty or whitespace-only.")
        return value

    @field_validator("timestamp", mode="before")
    @classmethod
    def validate_timestamp(cls, value: Any) -> datetime | None:
        return parse_strict_timestamp(value)

    @field_validator("metadata", mode="before")
    @classmethod
    def validate_metadata(cls, value: Any) -> dict[str, Any]:
        return validate_metadata_dict(value)


class ConversationInput(BaseModel):
    """Incoming voice-agent conversation transcript payload."""

    conversation_id: str | None = Field(default=None, max_length=64)
    external_id: str | None = Field(default=None, max_length=128)
    agent_id: str = Field(..., min_length=1, max_length=128)
    channel: str = Field(default="voice", min_length=1, max_length=64)
    messages: list[MessageInput] = Field(..., min_length=1, max_length=500)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("conversation_id")
    @classmethod
    def validate_conversation_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("conversation_id cannot be blank when provided.")
        if not _SAFE_ID_PATTERN.match(cleaned):
            raise ValueError("conversation_id may only contain letters, digits, '.', '_', ':', or '-'.")
        return cleaned

    @field_validator("external_id")
    @classmethod
    def validate_external_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("external_id cannot be blank when provided.")
        return cleaned

    @field_validator("agent_id")
    @classmethod
    def validate_agent_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("agent_id is required and cannot be empty or whitespace-only.")
        return cleaned

    @field_validator("channel")
    @classmethod
    def validate_channel(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not cleaned:
            raise ValueError("channel cannot be empty or whitespace-only.")
        return cleaned

    @field_validator("metadata", mode="before")
    @classmethod
    def validate_metadata(cls, value: Any) -> dict[str, Any]:
        return validate_metadata_dict(value)

    @model_validator(mode="after")
    def validate_message_uniqueness(self) -> "ConversationInput":
        seen_ids: set[str] = set()
        seen_turns: set[int] = set()
        for msg in self.messages:
            if msg.message_id is not None:
                if msg.message_id in seen_ids:
                    raise ValueError(f"Duplicate message_id '{msg.message_id}' in conversation.")
                seen_ids.add(msg.message_id)
            if msg.turn_index is not None:
                if msg.turn_index in seen_turns:
                    raise ValueError(f"Duplicate turn_index {msg.turn_index} in conversation.")
                seen_turns.add(msg.turn_index)
        return self


class BatchConversationInput(BaseModel):
    """Batch ingestion envelope isolating per-conversation validation failures."""

    conversations: list[Any] = Field(..., min_length=1)


class ConversationIngestionResponse(BaseModel):
    """Structured response returned after ingesting or replaying a conversation."""

    conversation_id: str
    external_id: str | None = None
    agent_id: str
    channel: str
    message_count: int = Field(..., ge=1)
    status: Literal["created", "replayed"]
    idempotent_replay: bool
    created_at: datetime


class BatchConversationItemResult(BaseModel):
    """Outcome for an individual item within a batch ingestion request."""

    index: int = Field(..., ge=0)
    conversation_id: str | None = None
    status: Literal["created", "replayed", "failed"]
    message_count: int = Field(default=0, ge=0)
    error_code: str | None = None
    error_message: str | None = None
    error_details: Any = None


class BatchIngestionResponse(BaseModel):
    """Summary of batch conversation ingestion results."""

    total_received: int = Field(..., ge=1)
    succeeded_count: int = Field(..., ge=0)
    created_count: int = Field(..., ge=0)
    replayed_count: int = Field(..., ge=0)
    failed_count: int = Field(..., ge=0)
    results: list[BatchConversationItemResult]



class ConversationListItem(BaseModel):
    """Summary of an ingested conversation for paginated listing."""

    conversation_id: str
    external_id: str | None = None
    agent_id: str | None = None
    channel: str
    message_count: int = Field(..., ge=0)
    created_at: datetime
    audit_count: int = Field(default=0, ge=0)
    latest_audit_id: str | None = None
    latest_audit_status: Literal["completed", "failed"] | None = None
    latest_risk_score: float | None = Field(default=None, ge=0.0, le=100.0)
    latest_risk_level: str | None = None


class PaginatedConversationListResponse(BaseModel):
    """Paginated list of ingested conversations."""

    total: int = Field(..., ge=0)
    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1)
    total_pages: int = Field(..., ge=0)
    items: list[ConversationListItem] = Field(default_factory=list)


class ConversationMessageResponse(BaseModel):
    """Redaction-safe transcript turn returned for timeline inspection."""

    message_id: str
    turn_index: int = Field(..., ge=0)
    speaker: str
    content: str
    redacted: bool = False
    timestamp: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ConversationDetailResponse(BaseModel):
    """Detailed ingested conversation with ordered, redaction-safe messages."""

    conversation_id: str
    external_id: str | None = None
    agent_id: str | None = None
    channel: str
    message_count: int = Field(..., ge=0)
    created_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)
    messages: list[ConversationMessageResponse] = Field(default_factory=list)
    audit_count: int = Field(default=0, ge=0)
    latest_audit_id: str | None = None
