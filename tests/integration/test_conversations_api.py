"""API integration tests for Phase 3 conversation ingestion and database persistence."""

from collections.abc import Generator
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from src.core.config import Settings
from src.database.connection import get_db
from src.main import create_app
from src.models.audit import ConversationRecord, MessageRecord
from src.services.ingestion_service import IngestionService


def _sample_payload(conversation_id: str | None = None, content: str = "Hello agent.") -> dict:
    body: dict = {
        "agent_id": "voice-support-bot",
        "external_id": "call-2026-001",
        "channel": "voice",
        "metadata": {"region": "us-east", "call_duration_sec": 42},
        "messages": [
            {
                "speaker": "user",
                "content": content,
                "timestamp": "2026-12-03T12:00:00Z",
                "metadata": {"confidence": 0.96},
            },
            {
                "speaker": "assistant",
                "content": "Hi! How can I help you today?",
                "timestamp": "2026-12-03T12:00:02Z",
            },
        ],
    }
    if conversation_id is not None:
        body["conversation_id"] = conversation_id
    return body


def test_single_conversation_ingestion_persists_to_database(
    client: TestClient, db_session: Session
) -> None:
    """POST /api/v1/conversations persists conversation and ordered messages in DB."""
    response = client.post("/api/v1/conversations", json=_sample_payload())
    assert response.status_code == 201
    data = response.json()
    assert data["status"] == "created"
    assert data["idempotent_replay"] is False
    assert data["message_count"] == 2
    assert data["agent_id"] == "voice-support-bot"
    generated_id = data["conversation_id"]
    assert len(generated_id) >= 32

    # Verify actual database rows
    convo = db_session.scalar(
        select(ConversationRecord).where(ConversationRecord.id == generated_id)
    )
    assert convo is not None
    assert convo.external_id == "call-2026-001"
    assert convo.message_count == 2
    assert convo.metadata_json == {"region": "us-east", "call_duration_sec": 42}

    messages = db_session.scalars(
        select(MessageRecord)
        .where(MessageRecord.conversation_id == generated_id)
        .order_by(MessageRecord.turn_index)
    ).all()
    assert len(messages) == 2
    assert messages[0].message_id == "msg-1"
    assert messages[0].speaker == "user"
    assert messages[0].content == "Hello agent."
    assert messages[1].message_id == "msg-2"
    assert messages[1].speaker == "assistant"


def test_duplicate_conversation_idempotency_and_conflict(
    client: TestClient, db_session: Session
) -> None:
    """Retrying identical payload replays 200 without duplicating DB rows; conflicting payload returns 409."""
    payload = _sample_payload(conversation_id="conv-fixed-100")

    r1 = client.post("/api/v1/conversations", json=payload)
    assert r1.status_code == 201
    assert r1.json()["status"] == "created"

    # Exact retry -> 200 idempotent replay
    r2 = client.post("/api/v1/conversations", json=payload)
    assert r2.status_code == 200
    assert r2.json()["status"] == "replayed"
    assert r2.json()["idempotent_replay"] is True

    # Verify DB still has exactly 1 conversation and 2 messages
    convo_count = db_session.scalar(
        select(func.count()).select_from(ConversationRecord).where(ConversationRecord.id == "conv-fixed-100")
    )
    msg_count = db_session.scalar(
        select(func.count()).select_from(MessageRecord).where(MessageRecord.conversation_id == "conv-fixed-100")
    )
    assert convo_count == 1
    assert msg_count == 2

    # Conflicting payload with same conversation_id -> 409 Conflict
    conflicting = _sample_payload(conversation_id="conv-fixed-100", content="Modified transcript")
    r3 = client.post("/api/v1/conversations", json=conflicting)
    assert r3.status_code == 409
    assert r3.json()["error"]["code"] == "duplicate_conversation"

    # Original message content remains intact
    stored_msg = db_session.scalar(
        select(MessageRecord).where(
            MessageRecord.conversation_id == "conv-fixed-100",
            MessageRecord.turn_index == 0,
        )
    )
    assert stored_msg is not None
    assert stored_msg.content == "Hello agent."


def test_invalid_inputs_return_422_without_echoing_sensitive_content(
    client: TestClient, db_session: Session
) -> None:
    """Invalid payloads fail with 422, write nothing to DB, and strip raw input values."""
    bad_payloads = [
        {"agent_id": "a1", "messages": []},  # empty messages
        {"messages": [{"speaker": "user", "content": "hi"}]},  # missing agent_id
        {"agent_id": "a1", "messages": [{"speaker": "hacker", "content": "SECRET_TEXT_DO_NOT_ECHO"}]},
        {"agent_id": "a1", "messages": [{"speaker": "user", "content": "   "}]},  # empty content
        {"agent_id": "a1", "messages": [{"speaker": "user", "content": "hi", "timestamp": "bad-ts"}]},
        {"agent_id": "a1", "metadata": ["invalid"], "messages": [{"speaker": "user", "content": "hi"}]},
    ]

    for payload in bad_payloads:
        resp = client.post("/api/v1/conversations", json=payload)
        assert resp.status_code == 422
        body = resp.json()
        assert body["error"]["code"] == "validation_error"
        assert "SECRET_TEXT_DO_NOT_ECHO" not in resp.text

    total = db_session.scalar(select(func.count()).select_from(ConversationRecord))
    assert total == 0


def test_batch_ingestion_isolates_invalid_items_and_persists_valid_ones(
    client: TestClient, db_session: Session
) -> None:
    """POST /api/v1/conversations/batch commits valid items and reports per-item failures."""
    # Pre-seed one conversation to also verify replay & conflict inside a batch
    seed = _sample_payload(conversation_id="conv-batch-existing", content="Original")
    assert client.post("/api/v1/conversations", json=seed).status_code == 201

    batch_payload = {
        "conversations": [
            _sample_payload(conversation_id="conv-batch-new-1"),
            {"agent_id": "bot", "messages": []},  # invalid: empty messages
            {"agent_id": "bot", "messages": [{"speaker": "invalid_role", "content": "hi"}]},  # invalid role
            _sample_payload(conversation_id="conv-batch-existing", content="Original"),  # valid replay
            _sample_payload(conversation_id="conv-batch-existing", content="Tampered"),  # conflict
            _sample_payload(conversation_id="conv-batch-new-2"),
        ]
    }

    resp = client.post("/api/v1/conversations/batch", json=batch_payload)
    assert resp.status_code == 200
    body = resp.json()

    assert body["total_received"] == 6
    assert body["succeeded_count"] == 3
    assert body["created_count"] == 2
    assert body["replayed_count"] == 1
    assert body["failed_count"] == 3

    statuses = [item["status"] for item in body["results"]]
    assert statuses == ["created", "failed", "failed", "replayed", "failed", "created"]
    assert body["results"][4]["error_code"] == "duplicate_conversation"

    # Verify DB contains exactly the 3 valid conversations (1 seeded + 2 newly created)
    ids = set(db_session.scalars(select(ConversationRecord.id)).all())
    assert ids == {"conv-batch-existing", "conv-batch-new-1", "conv-batch-new-2"}


def test_batch_regression_valid_with_invalid_speaker_timestamp_and_empty_messages(
    client: TestClient, db_session: Session
) -> None:
    """Regression: batch with 1 valid + invalid speaker + invalid timestamp + empty messages."""
    batch_payload = {
        "conversations": [
            _sample_payload(conversation_id="conv-reg-valid"),
            {
                "conversation_id": "conv-reg-bad-speaker",
                "agent_id": "voice-bot",
                "messages": [{"speaker": "moderator", "content": "Invalid role"}],
            },
            {
                "conversation_id": "conv-reg-bad-ts",
                "agent_id": "voice-bot",
                "messages": [
                    {
                        "speaker": "user",
                        "content": "Bad timestamp",
                        "timestamp": "not-a-timestamp",
                    }
                ],
            },
            {
                "conversation_id": "conv-reg-empty-msgs",
                "agent_id": "voice-bot",
                "messages": [],
            },
        ]
    }

    resp = client.post("/api/v1/conversations/batch", json=batch_payload)
    assert resp.status_code == 200
    body = resp.json()

    assert body["total_received"] == 4
    assert body["succeeded_count"] == 1
    assert body["created_count"] == 1
    assert body["failed_count"] == 3

    results = body["results"]
    assert results[0]["status"] == "created"
    assert results[0]["conversation_id"] == "conv-reg-valid"
    assert results[0]["message_count"] == 2

    for idx in (1, 2, 3):
        assert results[idx]["status"] == "failed"
        assert results[idx]["error_code"] == "validation_error"
        assert isinstance(results[idx]["error_details"], list)
        assert len(results[idx]["error_details"]) >= 1

    # Verify DB persisted only the valid conversation and its 2 messages
    persisted_convos = db_session.scalars(select(ConversationRecord)).all()
    assert [c.id for c in persisted_convos] == ["conv-reg-valid"]
    persisted_msgs = db_session.scalars(
        select(MessageRecord).where(MessageRecord.conversation_id == "conv-reg-valid")
    ).all()
    assert len(persisted_msgs) == 2


def test_oversized_request_rejected_with_413(
    tmp_path: Path, db_session: Session
) -> None:
    """Requests exceeding max_request_bytes are rejected with 413 without DB writes."""
    tiny_settings = Settings(
        environment="test",
        database_url=f"sqlite:///{(tmp_path / 'size_test.db').as_posix()}",
        auto_create_tables=False,
        max_request_bytes=1024,
    )
    app = create_app(custom_settings=tiny_settings)

    def _override_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as local_client:
        huge_payload = _sample_payload(content="A" * 2048)
        resp = local_client.post("/api/v1/conversations", json=huge_payload)
        assert resp.status_code == 413
        assert resp.json()["error"]["code"] == "payload_too_large"


def test_internal_database_error_does_not_leak_details(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unexpected database exceptions return sanitized 500 responses."""
    def _broken_ingest(*args, **kwargs):
        raise SQLAlchemyError("sqlite3.OperationalError: secret internal SQL table_xyz")

    monkeypatch.setattr(IngestionService, "ingest_conversation", _broken_ingest)
    resp = client.post("/api/v1/conversations", json=_sample_payload())
    assert resp.status_code == 500
    assert resp.json()["error"]["code"] == "internal_server_error"
    assert "sqlite3" not in resp.text
    assert "table_xyz" not in resp.text


def test_optional_api_key_protection(
    tmp_path: Path, db_session: Session
) -> None:
    """When AUDIT_API_KEY is configured, requests without valid X-API-Key return 401."""
    secured_settings = Settings(
        environment="test",
        database_url=f"sqlite:///{(tmp_path / 'auth_test.db').as_posix()}",
        auto_create_tables=False,
        audit_api_key="top-secret-key",
    )
    app = create_app(custom_settings=secured_settings)

    def _override_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as secured_client:
        unauth = secured_client.post("/api/v1/conversations", json=_sample_payload())
        assert unauth.status_code == 401

        auth = secured_client.post(
            "/api/v1/conversations",
            json=_sample_payload(),
            headers={"X-API-Key": "top-secret-key"},
        )
        assert auth.status_code == 201



def test_list_and_get_conversation_detail_with_redaction_and_cors(
    client: TestClient,
) -> None:
    """GET /conversations and GET /conversations/{id} list transcripts safely and emit dev CORS headers."""
    p1 = _sample_payload(
        conversation_id="conv-list-001",
        content="My email is alice@example.com and my SSN is 123-45-6789.",
    )
    p2 = _sample_payload(conversation_id="conv-list-002", content="Just checking my status.")
    assert client.post("/api/v1/conversations", json=p1).status_code == 201
    assert client.post("/api/v1/conversations", json=p2).status_code == 201

    # CORS headers for dev frontend origin
    cors_resp = client.get(
        "/api/v1/conversations",
        headers={"Origin": "http://localhost:5173"},
    )
    assert cors_resp.status_code == 200
    assert cors_resp.headers.get("access-control-allow-origin") == "http://localhost:5173"
    data = cors_resp.json()
    assert data["total"] == 2
    assert len(data["items"]) == 2

    # Search filter by conversation_id
    filtered = client.get("/api/v1/conversations", params={"search": "conv-list-001"}).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["conversation_id"] == "conv-list-001"
    assert filtered["items"][0]["message_count"] == 2

    # Detail timeline returns redacted sensitive tokens
    detail_resp = client.get("/api/v1/conversations/conv-list-001")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["conversation_id"] == "conv-list-001"
    assert len(detail["messages"]) == 2
    assert detail["messages"][0]["redacted"] is True
    assert "alice@example.com" not in detail["messages"][0]["content"]
    assert "123-45-6789" not in detail["messages"][0]["content"]
    assert "[REDACTED_EMAIL]" in detail["messages"][0]["content"]
    assert "[REDACTED_GOV_ID]" in detail["messages"][0]["content"]

    assert client.get("/api/v1/conversations/does-not-exist").status_code == 404
