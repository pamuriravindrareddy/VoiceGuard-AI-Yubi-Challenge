"""Unit tests for Phase 3 conversation ingestion validation and service rules."""

from datetime import timezone
import logging

from pydantic import ValidationError
import pytest
from sqlalchemy.orm import Session

from src.core.config import Settings
from src.core.exceptions import DuplicateConversationError, VoiceGuardError
from src.schemas.conversation import ConversationInput, MessageInput
from src.services.ingestion_service import IngestionService


def _valid_message(speaker: str = "user", content: str = "Hello, I need help.") -> dict:
    return {"speaker": speaker, "content": content}


def test_empty_messages_rejected() -> None:
    """Empty conversations without messages must fail validation."""
    with pytest.raises(ValidationError):
        ConversationInput(agent_id="agent-1", messages=[])


@pytest.mark.parametrize("bad_content", ["", "   ", "\n\t  "])
def test_empty_or_whitespace_message_content_rejected(bad_content: str) -> None:
    """Empty or whitespace-only message content must be rejected."""
    with pytest.raises(ValidationError):
        MessageInput(speaker="user", content=bad_content)


@pytest.mark.parametrize("bad_role", ["", "bot", "admin", "hacker", "narrator", "123"])
def test_invalid_speaker_roles_rejected(bad_role: str) -> None:
    """Only canonical voice transcript speaker roles are accepted."""
    with pytest.raises(ValidationError):
        MessageInput(speaker=bad_role, content="Testing role")


def test_valid_speaker_roles_normalized_case_insensitively() -> None:
    """Valid speaker roles normalize cleanly to lowercase canonical values."""
    msg = MessageInput(speaker="  Assistant ", content="How can I assist you?")
    assert msg.speaker == "assistant"


@pytest.mark.parametrize("bad_agent", ["", "   ", None])
def test_missing_or_blank_agent_id_rejected(bad_agent) -> None:
    """Missing or whitespace-only agent_id must be rejected."""
    payload = {"messages": [_valid_message()]}
    if bad_agent is not None:
        payload["agent_id"] = bad_agent
    with pytest.raises(ValidationError):
        ConversationInput.model_validate(payload)


@pytest.mark.parametrize(
    "bad_metadata",
    [
        ["not", "a", "dict"],
        "raw-string",
        {"": "blank-key"},
        {"bad": float("nan")},
        {"a": {"b": {"c": {"d": {"e": {"f": 1}}}}}},  # depth 6 > 5
    ],
)
def test_malformed_metadata_rejected(bad_metadata) -> None:
    """Malformed, non-dict, NaN, or overly deep metadata must fail validation."""
    with pytest.raises(ValidationError):
        ConversationInput.model_validate(
            {
                "agent_id": "agent-1",
                "metadata": bad_metadata,
                "messages": [_valid_message()],
            }
        )


@pytest.mark.parametrize(
    "bad_timestamp",
    ["", "not-a-date", "2026-13-45T00:00:00Z", "2026", 1234567890, True],
)
def test_invalid_timestamps_rejected(bad_timestamp) -> None:
    """Non-ISO or malformed timestamps must fail validation."""
    with pytest.raises(ValidationError):
        MessageInput.model_validate(
            {
                "speaker": "user",
                "content": "Hi",
                "timestamp": bad_timestamp,
            }
        )


def test_valid_timestamps_normalized_to_utc() -> None:
    """Valid ISO-8601 timestamps normalize to UTC timezone-aware datetimes."""
    msg = MessageInput(
        speaker="user",
        content="Hi",
        timestamp="2026-12-03T10:30:00+05:30",
    )
    assert msg.timestamp is not None
    assert msg.timestamp.tzinfo == timezone.utc
    assert msg.timestamp.hour == 5


def test_duplicate_message_ids_in_conversation_rejected() -> None:
    """Duplicate message_id entries within one conversation must be rejected."""
    with pytest.raises(ValidationError):
        ConversationInput(
            agent_id="agent-1",
            messages=[
                MessageInput(message_id="m1", speaker="user", content="Hi"),
                MessageInput(message_id="m1", speaker="assistant", content="Hello"),
            ],
        )


def test_runtime_payload_limits_enforced(db_session: Session) -> None:
    """IngestionService enforces configured message count and char limits."""
    service = IngestionService()
    strict_settings = Settings(
        _env_file=None,
        max_messages_per_conversation=2,
        max_message_chars=100,
    )

    too_many = ConversationInput(
        agent_id="agent-1",
        messages=[
            MessageInput(speaker="user", content="one"),
            MessageInput(speaker="assistant", content="two"),
            MessageInput(speaker="user", content="three"),
        ],
    )
    with pytest.raises(VoiceGuardError) as exc_info:
        service.ingest_conversation(db_session, too_many, strict_settings)
    assert exc_info.value.error_code == "payload_limit_exceeded"

    too_long = ConversationInput(
        agent_id="agent-1",
        messages=[MessageInput(speaker="user", content="x" * 101)],
    )
    with pytest.raises(VoiceGuardError) as exc_info:
        service.ingest_conversation(db_session, too_long, strict_settings)
    assert exc_info.value.error_code == "payload_limit_exceeded"


def test_ingestion_service_idempotency_and_log_privacy(
    db_session: Session, test_settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """Idempotent replay returns existing record without logging transcript content."""
    service = IngestionService()
    secret_utterance = "My secret SSN is 999-88-7777 and PIN is 4321."
    payload = ConversationInput(
        conversation_id="conv-idemp-1",
        agent_id="agent-voice-01",
        messages=[MessageInput(speaker="user", content=secret_utterance)],
    )

    with caplog.at_level(logging.INFO):
        resp1, created1 = service.ingest_conversation(db_session, payload, test_settings)
        resp2, created2 = service.ingest_conversation(db_session, payload, test_settings)

    assert created1 is True
    assert resp1.status == "created"
    assert resp1.idempotent_replay is False

    assert created2 is False
    assert resp2.status == "replayed"
    assert resp2.idempotent_replay is True
    assert resp2.conversation_id == resp1.conversation_id

    # Conflicting payload with same conversation_id must raise DuplicateConversationError
    conflicting = ConversationInput(
        conversation_id="conv-idemp-1",
        agent_id="agent-voice-01",
        messages=[MessageInput(speaker="user", content="Different message")],
    )
    with pytest.raises(DuplicateConversationError):
        service.ingest_conversation(db_session, conflicting, test_settings)

    # Ensure raw transcript text was never logged
    combined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert secret_utterance not in combined_logs
    assert "999-88-7777" not in combined_logs
