"""Conversation ingestion endpoints for single and batch transcript submission."""

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from src.core.config import Settings, get_settings
from src.core.security import verify_api_key
from src.database.connection import get_db
from src.schemas.conversation import (
    BatchConversationInput,
    BatchIngestionResponse,
    ConversationDetailResponse,
    ConversationIngestionResponse,
    ConversationInput,
    PaginatedConversationListResponse,
)
from src.services.ingestion_service import IngestionService

router = APIRouter(
    prefix="/conversations",
    tags=["Conversations"],
    dependencies=[Depends(verify_api_key)],
)

_ingestion_service = IngestionService()


@router.post(
    "",
    response_model=ConversationIngestionResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        200: {"description": "Idempotent replay of an already-ingested conversation"},
        201: {"description": "Conversation successfully ingested"},
        409: {"description": "Conflict: conversation_id already exists with different payload"},
        413: {"description": "Payload exceeds maximum allowed request size"},
        422: {"description": "Conversation payload validation failed"},
    },
)
def ingest_conversation(
    payload: ConversationInput,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ConversationIngestionResponse:
    """Ingest, validate, deduplicate, and persist a single conversation transcript."""
    result, created = _ingestion_service.ingest_conversation(db, payload, settings)
    response.status_code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
    return result


@router.post(
    "/batch",
    response_model=BatchIngestionResponse,
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Batch processed with per-conversation status summary"},
        413: {"description": "Payload exceeds maximum allowed request size"},
        422: {"description": "Batch envelope invalid or batch size exceeded"},
    },
)
def ingest_conversations_batch(
    payload: BatchConversationInput,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> BatchIngestionResponse:
    """Ingest multiple conversations while isolating per-conversation validation failures."""
    return _ingestion_service.ingest_batch(db, payload.conversations, settings)



@router.get(
    "",
    response_model=PaginatedConversationListResponse,
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Paginated list of ingested conversations"},
        422: {"description": "Invalid pagination parameters"},
    },
)
def list_conversations(
    search: str | None = Query(default=None, max_length=128),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> PaginatedConversationListResponse:
    """List ingested conversations with optional search and latest audit metadata."""
    return _ingestion_service.list_conversations(
        db,
        search=search,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{conversation_id}",
    response_model=ConversationDetailResponse,
    status_code=status.HTTP_200_OK,
    responses={
        200: {"description": "Conversation metadata and redaction-safe message timeline"},
        404: {"description": "Conversation not found"},
    },
)
def get_conversation_detail(
    conversation_id: str,
    db: Session = Depends(get_db),
) -> ConversationDetailResponse:
    """Retrieve metadata and ordered, redacted message turns for a conversation."""
    return _ingestion_service.get_conversation_detail(db, conversation_id)
