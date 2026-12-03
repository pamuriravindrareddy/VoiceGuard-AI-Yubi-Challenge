"""Transactional conversation ingestion, normalization, and idempotency service."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
from typing import Any
import uuid

from pydantic import ValidationError
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from src.analyzers.ai.redaction import redact_text_for_ai
from src.core.config import Settings, get_settings
from src.core.exceptions import (
    DuplicateConversationError,
    ResourceNotFoundError,
    VoiceGuardError,
    sanitize_validation_errors,
)
from src.core.logging import get_logger
from src.models.audit import AuditReportRecord, ConversationRecord, MessageRecord
from src.schemas.conversation import (
    BatchConversationItemResult,
    BatchIngestionResponse,
    ConversationDetailResponse,
    ConversationIngestionResponse,
    ConversationInput,
    ConversationListItem,
    ConversationMessageResponse,
    PaginatedConversationListResponse,
    validate_metadata_dict,
)

logger = get_logger(__name__)


@dataclass(frozen=True)
class _NormalizedMessage:
    message_id: str
    turn_index: int
    speaker: str
    content: str
    timestamp: datetime | None
    metadata: dict[str, Any]


@dataclass(frozen=True)
class _NormalizedConversation:
    conversation_id: str
    external_id: str | None
    agent_id: str
    channel: str
    metadata: dict[str, Any]
    messages: tuple[_NormalizedMessage, ...]


def _to_utc_iso(dt: datetime | None) -> str | None:
    """Convert naive or aware datetimes to a canonical UTC ISO-8601 string."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


def _safe_extract_id(raw_item: Any) -> str | None:
    """Safely extract conversation_id from unvalidated dict input for error reporting."""
    if isinstance(raw_item, dict):
        cid = raw_item.get("conversation_id")
        if isinstance(cid, str) and cid.strip():
            return cid.strip()[:64]
    return None


class IngestionService:
    """Validates, normalizes, deduplicates, and persists conversation transcripts."""

    def _validate_runtime_limits(
        self, payload: ConversationInput, settings: Settings
    ) -> None:
        """Enforce configurable size and metadata bounds from Settings."""
        if len(payload.messages) > settings.max_messages_per_conversation:
            raise VoiceGuardError(
                f"Conversation contains {len(payload.messages)} messages, exceeding limit of "
                f"{settings.max_messages_per_conversation}.",
                status_code=422,
                error_code="payload_limit_exceeded",
                details={"max_messages_per_conversation": settings.max_messages_per_conversation},
            )

        try:
            validate_metadata_dict(
                payload.metadata,
                max_bytes=settings.max_metadata_bytes,
                max_depth=settings.max_metadata_depth,
            )
        except ValueError as exc:
            raise VoiceGuardError(
                str(exc),
                status_code=422,
                error_code="malformed_metadata",
            ) from exc

        for idx, msg in enumerate(payload.messages):
            if len(msg.content) > settings.max_message_chars:
                raise VoiceGuardError(
                    f"Message at index {idx} exceeds maximum length of {settings.max_message_chars} characters.",
                    status_code=422,
                    error_code="payload_limit_exceeded",
                    details={"message_index": idx, "max_message_chars": settings.max_message_chars},
                )
            try:
                validate_metadata_dict(
                    msg.metadata,
                    max_bytes=settings.max_metadata_bytes,
                    max_depth=settings.max_metadata_depth,
                )
            except ValueError as exc:
                raise VoiceGuardError(
                    f"Message at index {idx} metadata error: {exc}",
                    status_code=422,
                    error_code="malformed_metadata",
                    details={"message_index": idx},
                ) from exc

    def _normalize(
        self, payload: ConversationInput, settings: Settings
    ) -> _NormalizedConversation:
        """Normalize conversation and assign deterministic defaults for omitted IDs/turns."""
        self._validate_runtime_limits(payload, settings)

        conversation_id = payload.conversation_id or str(uuid.uuid4())
        normalized_messages: list[_NormalizedMessage] = []
        seen_ids: set[str] = set()
        seen_turns: set[int] = set()

        for idx, msg in enumerate(payload.messages):
            turn_index = msg.turn_index if msg.turn_index is not None else idx
            if turn_index in seen_turns:
                raise VoiceGuardError(
                    f"Conflicting turn_index {turn_index} after normalization.",
                    status_code=422,
                    error_code="validation_error",
                )
            seen_turns.add(turn_index)

            message_id = msg.message_id or f"msg-{turn_index + 1}"
            if message_id in seen_ids:
                raise VoiceGuardError(
                    f"Conflicting message_id '{message_id}' after normalization.",
                    status_code=422,
                    error_code="validation_error",
                )
            seen_ids.add(message_id)

            normalized_messages.append(
                _NormalizedMessage(
                    message_id=message_id,
                    turn_index=turn_index,
                    speaker=msg.speaker,
                    content=msg.content,
                    timestamp=msg.timestamp,
                    metadata=msg.metadata,
                )
            )

        normalized_messages.sort(key=lambda m: m.turn_index)
        return _NormalizedConversation(
            conversation_id=conversation_id,
            external_id=payload.external_id,
            agent_id=payload.agent_id,
            channel=payload.channel,
            metadata=payload.metadata,
            messages=tuple(normalized_messages),
        )

    @staticmethod
    def _fingerprint_normalized(convo: _NormalizedConversation) -> str:
        """Compute canonical SHA-256 fingerprint for idempotency checks."""
        canonical = {
            "conversation_id": convo.conversation_id,
            "external_id": convo.external_id,
            "agent_id": convo.agent_id,
            "channel": convo.channel,
            "metadata": convo.metadata,
            "messages": [
                {
                    "message_id": m.message_id,
                    "turn_index": m.turn_index,
                    "speaker": m.speaker,
                    "content": m.content,
                    "timestamp": _to_utc_iso(m.timestamp),
                    "metadata": m.metadata,
                }
                for m in convo.messages
            ],
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @staticmethod
    def _fingerprint_record(record: ConversationRecord) -> str:
        """Compute canonical SHA-256 fingerprint from persisted ORM rows."""
        ordered_messages = sorted(record.messages, key=lambda m: m.turn_index)
        canonical = {
            "conversation_id": record.id,
            "external_id": record.external_id,
            "agent_id": record.agent_id,
            "channel": record.channel,
            "metadata": record.metadata_json,
            "messages": [
                {
                    "message_id": m.message_id,
                    "turn_index": m.turn_index,
                    "speaker": m.speaker,
                    "content": m.content,
                    "timestamp": _to_utc_iso(m.timestamp),
                    "metadata": m.metadata_json,
                }
                for m in ordered_messages
            ],
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _load_existing(
        self, db: Session, conversation_id: str
    ) -> ConversationRecord | None:
        stmt = (
            select(ConversationRecord)
            .options(selectinload(ConversationRecord.messages))
            .where(ConversationRecord.id == conversation_id)
        )
        return db.scalar(stmt)

    def _resolve_duplicate(
        self,
        existing: ConversationRecord,
        normalized: _NormalizedConversation,
    ) -> ConversationIngestionResponse:
        if self._fingerprint_record(existing) == self._fingerprint_normalized(normalized):
            logger.info(
                "Idempotent conversation replay",
                extra={
                    "conversation_id": existing.id,
                    "agent_id": existing.agent_id,
                    "message_count": existing.message_count,
                },
            )
            return ConversationIngestionResponse(
                conversation_id=existing.id,
                external_id=existing.external_id,
                agent_id=existing.agent_id or normalized.agent_id,
                channel=existing.channel,
                message_count=existing.message_count,
                status="replayed",
                idempotent_replay=True,
                created_at=existing.created_at,
            )
        raise DuplicateConversationError(normalized.conversation_id)

    def ingest_conversation(
        self,
        db: Session,
        payload: ConversationInput,
        settings: Settings | None = None,
    ) -> tuple[ConversationIngestionResponse, bool]:
        """Persist a single validated conversation or return an idempotent replay.

        Returns a tuple of ``(response, created)`` where ``created`` is True for new
        records and False for idempotent replays.
        """
        cfg = settings or get_settings()
        normalized = self._normalize(payload, cfg)

        existing = self._load_existing(db, normalized.conversation_id)
        if existing is not None:
            return self._resolve_duplicate(existing, normalized), False

        record = ConversationRecord(
            id=normalized.conversation_id,
            external_id=normalized.external_id,
            agent_id=normalized.agent_id,
            channel=normalized.channel,
            message_count=len(normalized.messages),
            metadata_json=normalized.metadata,
            messages=[
                MessageRecord(
                    conversation_id=normalized.conversation_id,
                    message_id=m.message_id,
                    turn_index=m.turn_index,
                    speaker=m.speaker,
                    content=m.content,
                    timestamp=m.timestamp,
                    metadata_json=m.metadata,
                )
                for m in normalized.messages
            ],
        )

        try:
            db.add(record)
            db.commit()
            db.refresh(record)
        except IntegrityError:
            db.rollback()
            concurrent = self._load_existing(db, normalized.conversation_id)
            if concurrent is not None:
                return self._resolve_duplicate(concurrent, normalized), False
            raise
        except SQLAlchemyError:
            db.rollback()
            raise

        logger.info(
            "Conversation ingested",
            extra={
                "conversation_id": record.id,
                "agent_id": record.agent_id,
                "message_count": record.message_count,
            },
        )
        return (
            ConversationIngestionResponse(
                conversation_id=record.id,
                external_id=record.external_id,
                agent_id=record.agent_id or normalized.agent_id,
                channel=record.channel,
                message_count=record.message_count,
                status="created",
                idempotent_replay=False,
                created_at=record.created_at,
            ),
            True,
        )

    def ingest_batch(
        self,
        db: Session,
        raw_conversations: list[Any],
        settings: Settings | None = None,
    ) -> BatchIngestionResponse:
        """Validate and persist a batch of conversations with per-item fault isolation."""
        cfg = settings or get_settings()
        if len(raw_conversations) > cfg.max_batch_size:
            raise VoiceGuardError(
                f"Batch size {len(raw_conversations)} exceeds maximum of {cfg.max_batch_size}.",
                status_code=422,
                error_code="batch_size_exceeded",
                details={"max_batch_size": cfg.max_batch_size},
            )

        results: list[BatchConversationItemResult] = []
        created_count = 0
        replayed_count = 0
        failed_count = 0

        for idx, raw_item in enumerate(raw_conversations):
            if not isinstance(raw_item, dict):
                failed_count += 1
                results.append(
                    BatchConversationItemResult(
                        index=idx,
                        status="failed",
                        error_code="validation_error",
                        error_message="Each conversation entry must be a JSON object.",
                    )
                )
                continue

            try:
                validated = ConversationInput.model_validate(raw_item)
                response, created = self.ingest_conversation(db, validated, cfg)
                if created:
                    created_count += 1
                else:
                    replayed_count += 1
                results.append(
                    BatchConversationItemResult(
                        index=idx,
                        conversation_id=response.conversation_id,
                        status=response.status,
                        message_count=response.message_count,
                    )
                )
            except ValidationError as exc:
                failed_count += 1
                results.append(
                    BatchConversationItemResult(
                        index=idx,
                        conversation_id=_safe_extract_id(raw_item),
                        status="failed",
                        error_code="validation_error",
                        error_message="Conversation payload validation failed.",
                        error_details=sanitize_validation_errors(list(exc.errors())),
                    )
                )
            except VoiceGuardError as exc:
                failed_count += 1
                results.append(
                    BatchConversationItemResult(
                        index=idx,
                        conversation_id=_safe_extract_id(raw_item),
                        status="failed",
                        error_code=exc.error_code,
                        error_message=exc.message,
                        error_details=exc.details,
                    )
                )
            except SQLAlchemyError as exc:
                db.rollback()
                failed_count += 1
                logger.error(
                    "Database error during batch item ingestion",
                    extra={"batch_index": idx, "error_type": type(exc).__name__},
                )
                results.append(
                    BatchConversationItemResult(
                        index=idx,
                        conversation_id=_safe_extract_id(raw_item),
                        status="failed",
                        error_code="internal_server_error",
                        error_message="Failed to persist conversation due to a database error.",
                    )
                )

        logger.info(
            "Batch ingestion completed",
            extra={
                "total_received": len(raw_conversations),
                "created_count": created_count,
                "replayed_count": replayed_count,
                "failed_count": failed_count,
            },
        )
        return BatchIngestionResponse(
            total_received=len(raw_conversations),
            succeeded_count=created_count + replayed_count,
            created_count=created_count,
            replayed_count=replayed_count,
            failed_count=failed_count,
            results=results,
        )


    @staticmethod
    def _ensure_utc(dt: datetime) -> datetime:
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def list_conversations(
        self,
        db: Session,
        *,
        search: str | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> PaginatedConversationListResponse:
        """List persisted conversations with optional ID/agent search and latest audit metadata."""
        conditions = []
        if search is not None and search.strip():
            term = f"%{search.strip()}%"
            conditions.append(
                or_(
                    ConversationRecord.id.ilike(term),
                    ConversationRecord.external_id.ilike(term),
                    ConversationRecord.agent_id.ilike(term),
                )
            )

        count_stmt = select(func.count()).select_from(ConversationRecord)
        if conditions:
            count_stmt = count_stmt.where(*conditions)
        total = int(db.scalar(count_stmt) or 0)

        data_stmt = select(ConversationRecord).options(selectinload(ConversationRecord.audit_reports))
        if conditions:
            data_stmt = data_stmt.where(*conditions)
        rows = db.scalars(
            data_stmt.order_by(ConversationRecord.created_at.desc(), ConversationRecord.id.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()

        items: list[ConversationListItem] = []
        for convo in rows:
            audits = sorted(
                convo.audit_reports,
                key=lambda a: (self._ensure_utc(a.created_at), a.id),
            )
            latest: AuditReportRecord | None = audits[-1] if audits else None
            items.append(
                ConversationListItem(
                    conversation_id=convo.id,
                    external_id=convo.external_id,
                    agent_id=convo.agent_id,
                    channel=convo.channel,
                    message_count=convo.message_count,
                    created_at=self._ensure_utc(convo.created_at),
                    audit_count=len(audits),
                    latest_audit_id=latest.id if latest else None,
                    latest_audit_status=latest.audit_status if latest else None,  # type: ignore[arg-type]
                    latest_risk_score=latest.risk_score if latest else None,
                    latest_risk_level=latest.risk_level if latest else None,
                )
            )

        total_pages = math.ceil(total / page_size) if total > 0 else 0
        return PaginatedConversationListResponse(
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
            items=items,
        )

    def get_conversation_detail(
        self, db: Session, conversation_id: str
    ) -> ConversationDetailResponse:
        """Fetch conversation metadata and ordered, PII-redacted message turns."""
        convo = db.scalar(
            select(ConversationRecord)
            .options(
                selectinload(ConversationRecord.messages),
                selectinload(ConversationRecord.audit_reports),
            )
            .where(ConversationRecord.id == conversation_id)
        )
        if convo is None:
            raise ResourceNotFoundError("Conversation", conversation_id)

        ordered_msgs = sorted(convo.messages, key=lambda m: (m.turn_index, m.message_id))
        messages: list[ConversationMessageResponse] = []
        for msg in ordered_msgs:
            safe_content, redactions = redact_text_for_ai(msg.content)
            messages.append(
                ConversationMessageResponse(
                    message_id=msg.message_id,
                    turn_index=msg.turn_index,
                    speaker=msg.speaker,
                    content=safe_content,
                    redacted=redactions > 0,
                    timestamp=self._ensure_utc(msg.timestamp) if msg.timestamp else None,
                    metadata=dict(msg.metadata_json or {}),
                )
            )

        audits = sorted(
            convo.audit_reports,
            key=lambda a: (self._ensure_utc(a.created_at), a.id),
        )
        latest = audits[-1] if audits else None
        return ConversationDetailResponse(
            conversation_id=convo.id,
            external_id=convo.external_id,
            agent_id=convo.agent_id,
            channel=convo.channel,
            message_count=convo.message_count,
            created_at=self._ensure_utc(convo.created_at),
            metadata=dict(convo.metadata_json or {}),
            messages=messages,
            audit_count=len(audits),
            latest_audit_id=latest.id if latest else None,
        )
