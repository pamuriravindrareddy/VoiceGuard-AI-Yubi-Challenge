"""Privacy-aware transcript redaction prior to optional AI analysis."""

import re

from src.analyzers.ai.models import RedactedTranscript, RedactedTurn
from src.analyzers.privacy.validators import is_valid_luhn, is_valid_ssn_format
from src.schemas.conversation import ConversationInput

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<![\d-])(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?![\d-])"
    r"|(?<![\d-])\+\d{1,3}[-.\s]\d{2,4}[-.\s]\d{3,4}[-.\s]\d{3,4}(?![\d-])"
)
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_SECRET_TOKEN_RE = re.compile(
    r"\bsk-[A-Za-z0-9]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{20,}\b|\bBearer\s+[A-Za-z0-9._-]{20,}\b"
)
_INLINE_CRED_RE = re.compile(
    r"(\b(?:atm\s+pin|pin\s+code|cvv|security\s+code|account\s+password|password)\s*(?:is|:)\s*)([A-Za-z0-9@#$%!*-]{3,})",
    re.IGNORECASE,
)
_LABELED_GOV_ID_RE = re.compile(
    r"(\b(?:passport\s+(?:number|no\.?)|driver's\s+license\s+(?:number|no\.?)|tax\s+id|national\s+id)\s*(?:is|:)\s*)([A-Za-z0-9-]{6,20})\b",
    re.IGNORECASE,
)


def redact_text_for_ai(text: str) -> tuple[str, int]:
    """Redact PII and credentials from text before external AI transmission."""
    count = 0

    def _replace_card(match: re.Match[str]) -> str:
        nonlocal count
        raw = match.group(0)
        if is_valid_luhn(raw):
            count += 1
            return "[REDACTED_CARD]"
        return raw

    def _replace_ssn(match: re.Match[str]) -> str:
        nonlocal count
        raw = match.group(0)
        if is_valid_ssn_format(raw):
            count += 1
            return "[REDACTED_GOV_ID]"
        return raw

    def _count_sub(pattern: re.Pattern[str], replacement: str, source: str) -> str:
        nonlocal count
        updated, n = pattern.subn(replacement, source)
        count += n
        return updated

    redacted = _CARD_RE.sub(_replace_card, text)
    redacted = _SSN_RE.sub(_replace_ssn, redacted)
    redacted = _count_sub(_SECRET_TOKEN_RE, "[REDACTED_CREDENTIAL]", redacted)

    def _replace_inline_cred(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}[REDACTED_CREDENTIAL]"

    def _replace_labeled_gov(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}[REDACTED_GOV_ID]"

    redacted = _INLINE_CRED_RE.sub(_replace_inline_cred, redacted)
    redacted = _LABELED_GOV_ID_RE.sub(_replace_labeled_gov, redacted)
    redacted = _count_sub(_EMAIL_RE, "[REDACTED_EMAIL]", redacted)
    redacted = _count_sub(_PHONE_RE, "[REDACTED_PHONE]", redacted)

    return redacted, count


def sanitize_transcript_for_ai(
    conversation: ConversationInput,
    *,
    apply_redaction: bool = True,
) -> RedactedTranscript:
    """Build a minimal, metadata-stripped transcript safe for AI inspection."""
    turns: list[tuple[int, str, str, str, bool]] = []
    for idx, msg in enumerate(conversation.messages):
        turn_index = msg.turn_index if msg.turn_index is not None else idx
        message_id = msg.message_id or f"msg-{turn_index + 1}"
        speaker = msg.speaker.strip().lower()
        has_tool_evidence = speaker == "tool"
        turns.append((turn_index, message_id, speaker, msg.content, has_tool_evidence))
    turns.sort(key=lambda t: t[0])

    total_redactions = 0
    redacted_turns: list[RedactedTurn] = []
    for turn_index, message_id, speaker, content, has_tool_evidence in turns:
        if apply_redaction:
            safe_text, n = redact_text_for_ai(content)
            total_redactions += n
        else:
            safe_text = content
        redacted_turns.append(
            RedactedTurn(
                message_id=message_id,
                turn_index=turn_index,
                speaker=speaker,
                redacted_content=safe_text,
                has_tool_evidence=has_tool_evidence,
            )
        )

    return RedactedTranscript(
        conversation_id=conversation.conversation_id or "transient-conversation",
        turns=redacted_turns,
        redaction_count=total_redactions,
    )
