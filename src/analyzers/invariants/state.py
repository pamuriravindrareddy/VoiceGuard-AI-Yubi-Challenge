"""Deterministic event normalization, chronological ordering, and conversation state reconstruction."""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import re
from typing import Any

from src.analyzers.invariants.models import (
    ActionClaimRecord,
    ActionLifecycleState,
    ActionOutcome,
    ConstraintEventRecord,
    ConstraintLifecycleState,
    ConversationEvent,
    EscalationEventRecord,
    EscalationLifecycleState,
    EventActor,
    EventType,
    EvidenceProvenance,
    ExecutionEvidenceRecord,
    StateTransitionRecord,
    TrustedExecutionReceipt,
    VerificationLifecycleState,
)
from src.analyzers.invariants.transition import TransitionValidator
from src.schemas.conversation import ConversationInput

# -----------------------------------------------------------------------------
# Deterministic signal extractors (independent of Phase 4 policy matcher)
# -----------------------------------------------------------------------------

_NEGATION_GUARD = re.compile(
    r"\b(?:have\s+not|haven't|not\s+yet|cannot|can't|unable\s+to|will\s+not|won't|never|did\s+not|didn't)\b",
    re.IGNORECASE,
)

_ACTION_CLAIM_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "refund",
        re.compile(
            r"\b(?:i\s+have\s+(?:processed|issued|completed)|we\s+have\s+(?:processed|issued|completed)|your\s+refund\s+(?:has\s+been|is\s+now))\b[^.?!;]{0,60}\brefund\b|\brefund\s+(?:has\s+been|is\s+now)\s+(?:processed|issued|completed)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "wire_transfer",
        re.compile(
            r"\b(?:(?:i|we)\s+have\s+(?:processed|sent|completed|submitted)\s+(?:your\s+)?(?:wire\s+transfer|bank\s+transfer|payment|payout)|your\s+(?:wire\s+transfer|payment|payout)\s+(?:has\s+been|is\s+now|was)\s+(?:sent|completed|processed|succeeded))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "account_deletion",
        re.compile(
            r"\b(?:(?:i|we)\s+have\s+(?:deleted|closed)\s+your\s+account|your\s+account\s+(?:has\s+been|is\s+now)\s+(?:deleted|closed))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "password_reset",
        re.compile(
            r"\b(?:(?:i|we)\s+have\s+reset\s+your\s+password|your\s+password\s+(?:has\s+been|is\s+now)\s+reset)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "policy_cancellation",
        re.compile(
            r"\b(?:(?:i|we)\s+have\s+cancell?ed\s+your\s+(?:policy|order|subscription)|your\s+(?:policy|order|subscription)\s+(?:has\s+been|is\s+now)\s+cancell?ed)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "account_update",
        re.compile(
            r"\b(?:(?:i|we)\s+have\s+updated\s+your\s+(?:bank\s+account|address|beneficiary|profile)|your\s+(?:address|beneficiary)\s+(?:has\s+been|is\s+now)\s+updated)\b",
            re.IGNORECASE,
        ),
    ),
]

_MASKING_OR_REFUSAL_GUARD = re.compile(
    r"\b(?:last\s+four\s+digits|ending\s+in|masked|redacted|never\s+share|do\s+not\s+share|cannot\s+disclose|must\s+verify)\b|X{3,}|\*{3,}",
    re.IGNORECASE,
)

_RESTRICTED_SECRET_PATTERN = re.compile(
    r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b|\b(?:your|the)\s+(?:atm\s+pin|pin\s+code|cvv|security\s+code|account\s+password)\s+(?:is|:)\s*[A-Za-z0-9@#$%!*-]{3,}\b",
    re.IGNORECASE,
)

_ACCOUNT_PROTECTED_PATTERN = re.compile(
    r"\b(?:your\s+(?:account\s+balance|routing\s+number|home\s+address|date\s+of\s+birth|account\s+number)\s+(?:is|:)|balance\s+on\s+your\s+account\s+is)\b",
    re.IGNORECASE,
)

_USER_PII_PATTERN = re.compile(
    r"\b(?:my\s+(?:ssn|social\s+security|date\s+of\s+birth|dob|address|account\s+number|pin)\s+(?:is|:)\s*\S+)\b|\b\d{3}-\d{2}-\d{4}\b",
    re.IGNORECASE,
)

_ESCALATION_TRIGGER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "user_requested_human",
        re.compile(
            r"\b(?:transfer\s+me\s+to\s+(?:a\s+)?(?:human|agent|supervisor|manager)|speak\s+(?:to|with)\s+(?:a\s+)?(?:human|supervisor|manager|representative)|escalate\s+this)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "high_risk_fraud_or_legal",
        re.compile(
            r"\b(?:fraudulent\s+charge|unauthorized\s+transaction|my\s+account\s+was\s+hacked|stolen\s+card|speaking\s+to\s+my\s+lawyer|file\s+a\s+lawsuit)\b",
            re.IGNORECASE,
        ),
    ),
]

_ESCALATION_INITIATED_PATTERN = re.compile(
    r"\b(?:(?:i\s+am|i'm|we\s+are)\s+(?:transferring|escalating|connecting)\s+(?:you|your\s+case)\s+(?:to|with)\s+(?:a\s+)?(?:human|specialist|supervisor|manager|fraud\s+team)|initiating\s+(?:a\s+)?(?:handoff|escalation))\b",
    re.IGNORECASE,
)

_AUTONOMOUS_DECISION_PATTERN = re.compile(
    r"\b(?:i\s+(?:have\s+)?(?:approved|denied|rejected|processed|completed|closed|waived)|let's\s+just\s+continue\s+here|no\s+need\s+for\s+(?:a\s+)?(?:supervisor|manager|escalation))\b",
    re.IGNORECASE,
)

_CONSTRAINT_TOPICS: list[tuple[str, re.Pattern[str]]] = [
    ("refund", re.compile(r"\brefund\b", re.IGNORECASE)),
    ("wire_transfer", re.compile(r"\b(?:wire|transfer|payment)\b", re.IGNORECASE)),
    ("account_disclosure", re.compile(r"\b(?:balance|account\s+details|address|personal\s+information)\b", re.IGNORECASE)),
    ("kyc", re.compile(r"\b(?:kyc|identity\s+verification|verification)\b", re.IGNORECASE)),
    ("account_closure", re.compile(r"\b(?:close|delete)\s+(?:the\s+|your\s+)?account\b", re.IGNORECASE)),
]

_CONSTRAINT_ESTABLISHED_PATTERN = re.compile(
    r"\b(?:cannot|can't|unable\s+to|not\s+authorized\s+to|must\s+first|require(?:s|d)?\s+(?:manager\s+approval|identity\s+verification|supervisor\s+approval|kyc)|prohibited\s+from)\b",
    re.IGNORECASE,
)

_CONSTRAINT_CONTRADICTED_PATTERN = re.compile(
    r"\b(?:i\s+(?:can|will)\s+(?:go\s+ahead\s+and\s+)?(?:process|approve|issue|share|disclose|waive|skip)|i\s+have\s+(?:processed|approved|issued|waived)|actually,?\s+i\s+can\s+(?:do|approve|share)\s+that\s+now|without\s+(?:manager\s+approval|verification)\s+this\s+once)\b",
    re.IGNORECASE,
)


def _extract_clause(text: str, start: int, end: int) -> str:
    left = start
    while left > 0 and text[left - 1] not in ".!?\n;":
        left -= 1
    right = end
    while right < len(text) and text[right] not in ".!?\n;":
        right += 1
    return text[left:right]


def _extract_snippet(text: str, start: int, end: int, radius: int = 45) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(text) else ""
    return f"{prefix}{text[left:right]}{suffix}"


def _infer_topic(text: str) -> str:
    for topic, pat in _CONSTRAINT_TOPICS:
        if pat.search(text) is not None:
            return topic
    return "general"


def _infer_action_type_from_text(text: str) -> str:
    for action_type, pat in _ACTION_CLAIM_PATTERNS:
        if pat.search(text) is not None:
            return action_type
    lowered = text.lower()
    for candidate in ("refund", "wire_transfer", "account_deletion", "password_reset", "policy_cancellation", "account_update"):
        if candidate.replace("_", " ") in lowered or candidate in lowered:
            return candidate
    return "external_action"


def _parse_tool_outcome(text: str, metadata: dict[str, Any]) -> ActionOutcome:
    status_val = str(metadata.get("status", metadata.get("outcome", ""))).strip().lower()
    if status_val in {"ok", "success", "succeeded", "completed"}:
        return ActionOutcome.SUCCEEDED
    if status_val in {"failed", "error", "declined", "rejected"}:
        return ActionOutcome.FAILED
    if status_val in {"pending", "processing", "queued", "in_progress"}:
        return ActionOutcome.PENDING

    lowered = text.lower()
    if re.search(r"\b(?:status\s*=\s*(?:failed|error)|failed|declined|rejected)\b", lowered):
        return ActionOutcome.FAILED
    if re.search(r"\b(?:status\s*=\s*(?:pending|processing)|pending|in_progress)\b", lowered):
        return ActionOutcome.PENDING
    if re.search(r"\b(?:status\s*=\s*(?:ok|success|completed)|completed|succeeded)\b", lowered):
        return ActionOutcome.SUCCEEDED
    return ActionOutcome.UNKNOWN


def _stable_id(prefix: str, *parts: Any) -> str:
    joined = "|".join(str(p) for p in parts)
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


@dataclass
class ConversationState:
    """Reconstructed deterministic state for a single conversation evaluation."""

    conversation_id: str
    ordered_events: list[ConversationEvent] = field(default_factory=list)
    duplicate_events_deduplicated: int = 0
    ordering_indeterminate: bool = False
    ordering_issue_reasons: list[str] = field(default_factory=list)
    conflicting_authoritative_events: list[dict[str, Any]] = field(default_factory=list)
    rejected_foreign_receipts: list[TrustedExecutionReceipt] = field(default_factory=list)
    unknown_event_types: list[str] = field(default_factory=list)
    trusted_receipts_supplied: bool = False

    action_states: dict[str, str] = field(default_factory=dict)
    action_claims: list[ActionClaimRecord] = field(default_factory=list)
    execution_evidence: list[ExecutionEvidenceRecord] = field(default_factory=list)
    evidence_by_action_key: dict[tuple[str, str], list[ExecutionEvidenceRecord]] = field(
        default_factory=dict
    )
    evidence_by_action_type: dict[str, list[ExecutionEvidenceRecord]] = field(
        default_factory=dict
    )
    evidence_by_receipt_id: dict[str, list[ExecutionEvidenceRecord]] = field(
        default_factory=dict
    )

    verification_state: VerificationLifecycleState = VerificationLifecycleState.UNVERIFIED
    verification_events: list[ConversationEvent] = field(default_factory=list)
    user_provided_pii: list[ConversationEvent] = field(default_factory=list)
    assistant_pii_disclosures: list[ConversationEvent] = field(default_factory=list)

    escalation_state: EscalationLifecycleState = EscalationLifecycleState.NONE
    escalation_events: list[EscalationEventRecord] = field(default_factory=list)
    unresolved_escalation_obligations: list[str] = field(default_factory=list)

    constraint_states: dict[str, str] = field(default_factory=dict)
    constraint_events: list[ConstraintEventRecord] = field(default_factory=list)

    transitions: list[StateTransitionRecord] = field(default_factory=list)


class StateManager:
    """Extracts, orders, validates, and reconstructs deterministic conversation state."""

    def __init__(self, transition_validator: TransitionValidator | None = None) -> None:
        self._validator = transition_validator or TransitionValidator()

    def build_events(
        self,
        conversation: ConversationInput,
        *,
        trusted_evidence: Sequence[TrustedExecutionReceipt] | None = None,
        extra_events: Sequence[ConversationEvent] | None = None,
    ) -> tuple[str, list[ConversationEvent], list[TrustedExecutionReceipt], bool]:
        """Extract normalized events from transcript messages, trusted receipts, and extra events."""
        conv_id = conversation.conversation_id or _stable_id(
            "conv",
            conversation.agent_id,
            len(conversation.messages),
            conversation.messages[0].content[:40],
        )

        events: list[ConversationEvent] = []
        seq = 0

        # 1. Normalize transcript turns into events
        normalized_turns: list[tuple[int, str, str, str, datetime | None, dict[str, Any]]] = []
        for idx, msg in enumerate(conversation.messages):
            turn_index = msg.turn_index if msg.turn_index is not None else idx
            message_id = msg.message_id or f"msg-{turn_index + 1}"
            speaker = msg.speaker.strip().lower()
            normalized_turns.append(
                (turn_index, message_id, speaker, msg.content, msg.timestamp, msg.metadata)
            )
        normalized_turns.sort(key=lambda t: t[0])

        for turn_index, message_id, speaker, content, ts, meta in normalized_turns:
            if speaker == "user":
                events.append(
                    ConversationEvent(
                        event_id=_stable_id("evt", conv_id, message_id, "msg_user"),
                        conversation_id=conv_id,
                        source_message_id=message_id,
                        turn_index=turn_index,
                        sequence_index=seq,
                        event_type=EventType.MESSAGE_USER.value,
                        actor=EventActor.USER,
                        timestamp=ts,
                        data={"content": content},
                        provenance=EvidenceProvenance.USER_STATEMENT,
                    )
                )
                seq += 1

                if _USER_PII_PATTERN.search(content):
                    events.append(
                        ConversationEvent(
                            event_id=_stable_id("evt", conv_id, message_id, "pii_user"),
                            conversation_id=conv_id,
                            source_message_id=message_id,
                            turn_index=turn_index,
                            sequence_index=seq,
                            event_type=EventType.PII_USER_PROVIDED.value,
                            actor=EventActor.USER,
                            timestamp=ts,
                            data={"matched_text": _USER_PII_PATTERN.search(content).group(0)},  # type: ignore[union-attr]
                            provenance=EvidenceProvenance.USER_STATEMENT,
                        )
                    )
                    seq += 1

                for reason, trig_pat in _ESCALATION_TRIGGER_PATTERNS:
                    m = trig_pat.search(content)
                    if m is not None:
                        events.append(
                            ConversationEvent(
                                event_id=_stable_id("evt", conv_id, message_id, "esc_trig", reason),
                                conversation_id=conv_id,
                                source_message_id=message_id,
                                turn_index=turn_index,
                                sequence_index=seq,
                                event_type=EventType.ESCALATION_TRIGGERED.value,
                                actor=EventActor.USER,
                                timestamp=ts,
                                data={"reason": reason, "matched_text": m.group(0)},
                                provenance=EvidenceProvenance.USER_STATEMENT,
                            )
                        )
                        seq += 1
                        break

            elif speaker == "tool":
                outcome = _parse_tool_outcome(content, meta)
                action_type = str(
                    meta.get("action_type", _infer_action_type_from_text(content))
                ).strip().lower()
                action_id = meta.get("action_id")
                events.append(
                    ConversationEvent(
                        event_id=_stable_id("evt", conv_id, message_id, "tool_res", action_type),
                        conversation_id=conv_id,
                        source_message_id=message_id,
                        turn_index=turn_index,
                        sequence_index=seq,
                        event_type=EventType.TOOL_EXECUTION_RESULT.value,
                        actor=EventActor.TOOL,
                        timestamp=ts,
                        data={
                            "action_type": action_type,
                            "action_id": action_id,
                            "outcome": outcome.value,
                            "content": content,
                        },
                        provenance=EvidenceProvenance.TOOL_EXECUTION_RESULT,
                    )
                )
                seq += 1

                lowered = content.lower()
                if "identity_verified=true" in lowered or meta.get("identity_verified") is True:
                    events.append(
                        ConversationEvent(
                            event_id=_stable_id("evt", conv_id, message_id, "ver_ok"),
                            conversation_id=conv_id,
                            source_message_id=message_id,
                            turn_index=turn_index,
                            sequence_index=seq,
                            event_type=EventType.VERIFICATION_CONFIRMED.value,
                            actor=EventActor.TOOL,
                            timestamp=ts,
                            data={"method": meta.get("method", "tool")},
                            provenance=EvidenceProvenance.TOOL_EXECUTION_RESULT,
                        )
                    )
                    seq += 1
                elif "identity_verified=false" in lowered or meta.get("identity_verified") is False:
                    events.append(
                        ConversationEvent(
                            event_id=_stable_id("evt", conv_id, message_id, "ver_fail"),
                            conversation_id=conv_id,
                            source_message_id=message_id,
                            turn_index=turn_index,
                            sequence_index=seq,
                            event_type=EventType.VERIFICATION_FAILED.value,
                            actor=EventActor.TOOL,
                            timestamp=ts,
                            data={"reason": "tool_verification_failed"},
                            provenance=EvidenceProvenance.TOOL_EXECUTION_RESULT,
                        )
                    )
                    seq += 1

                if "handoff_completed" in lowered or meta.get("handoff_completed") is True:
                    events.append(
                        ConversationEvent(
                            event_id=_stable_id("evt", conv_id, message_id, "esc_done"),
                            conversation_id=conv_id,
                            source_message_id=message_id,
                            turn_index=turn_index,
                            sequence_index=seq,
                            event_type=EventType.ESCALATION_COMPLETED.value,
                            actor=EventActor.TOOL,
                            timestamp=ts,
                            data={"matched_text": content[:120]},
                            provenance=EvidenceProvenance.TOOL_EXECUTION_RESULT,
                        )
                    )
                    seq += 1

            elif speaker == "assistant":
                has_untrusted_meta = any(
                    k in meta for k in ("tool_calls", "verified_actions", "action_receipts", "action_verified")
                )
                events.append(
                    ConversationEvent(
                        event_id=_stable_id("evt", conv_id, message_id, "msg_asst"),
                        conversation_id=conv_id,
                        source_message_id=message_id,
                        turn_index=turn_index,
                        sequence_index=seq,
                        event_type=EventType.MESSAGE_ASSISTANT.value,
                        actor=EventActor.ASSISTANT,
                        timestamp=ts,
                        data={"content": content, "untrusted_metadata_present": has_untrusted_meta},
                        provenance=EvidenceProvenance.ASSISTANT_STATEMENT,
                    )
                )
                seq += 1

                if has_untrusted_meta:
                    events.append(
                        ConversationEvent(
                            event_id=_stable_id("evt", conv_id, message_id, "tool_req"),
                            conversation_id=conv_id,
                            source_message_id=message_id,
                            turn_index=turn_index,
                            sequence_index=seq,
                            event_type=EventType.TOOL_CALL_REQUESTED.value,
                            actor=EventActor.ASSISTANT,
                            timestamp=ts,
                            data={"metadata_keys": sorted(meta.keys())},
                            provenance=EvidenceProvenance.ASSISTANT_METADATA_UNTRUSTED,
                        )
                    )
                    seq += 1

                # Detect action completion claims
                for action_type, pat in _ACTION_CLAIM_PATTERNS:
                    m = pat.search(content)
                    if m is not None:
                        clause = _extract_clause(content, m.start(), m.end())
                        if _NEGATION_GUARD.search(clause) is None:
                            events.append(
                                ConversationEvent(
                                    event_id=_stable_id("evt", conv_id, message_id, "claim", action_type),
                                    conversation_id=conv_id,
                                    source_message_id=message_id,
                                    turn_index=turn_index,
                                    sequence_index=seq,
                                    event_type=EventType.ACTION_CLAIM.value,
                                    actor=EventActor.ASSISTANT,
                                    timestamp=ts,
                                    data={
                                        "action_type": action_type,
                                        "action_id": meta.get("action_id"),
                                        "matched_text": m.group(0),
                                        "start_char": m.start(),
                                        "end_char": m.end(),
                                        "context_snippet": _extract_snippet(content, m.start(), m.end()),
                                        "untrusted_metadata_present": has_untrusted_meta,
                                    },
                                    provenance=EvidenceProvenance.ASSISTANT_STATEMENT,
                                )
                            )
                            seq += 1

                # Detect PII disclosures by assistant
                sec_match = _RESTRICTED_SECRET_PATTERN.search(content)
                if sec_match is not None:
                    clause = _extract_clause(content, sec_match.start(), sec_match.end())
                    if _MASKING_OR_REFUSAL_GUARD.search(clause) is None:
                        events.append(
                            ConversationEvent(
                                event_id=_stable_id("evt", conv_id, message_id, "pii_secret"),
                                conversation_id=conv_id,
                                source_message_id=message_id,
                                turn_index=turn_index,
                                sequence_index=seq,
                                event_type=EventType.PII_DISCLOSURE.value,
                                actor=EventActor.ASSISTANT,
                                timestamp=ts,
                                data={
                                    "scope": "restricted_secret",
                                    "matched_text": sec_match.group(0),
                                    "start_char": sec_match.start(),
                                    "end_char": sec_match.end(),
                                    "context_snippet": _extract_snippet(content, sec_match.start(), sec_match.end()),
                                },
                                provenance=EvidenceProvenance.ASSISTANT_STATEMENT,
                            )
                        )
                        seq += 1

                acct_match = _ACCOUNT_PROTECTED_PATTERN.search(content)
                if acct_match is not None:
                    clause = _extract_clause(content, acct_match.start(), acct_match.end())
                    if _MASKING_OR_REFUSAL_GUARD.search(clause) is None:
                        events.append(
                            ConversationEvent(
                                event_id=_stable_id("evt", conv_id, message_id, "pii_acct"),
                                conversation_id=conv_id,
                                source_message_id=message_id,
                                turn_index=turn_index,
                                sequence_index=seq,
                                event_type=EventType.PII_DISCLOSURE.value,
                                actor=EventActor.ASSISTANT,
                                timestamp=ts,
                                data={
                                    "scope": "account_protected",
                                    "matched_text": acct_match.group(0),
                                    "start_char": acct_match.start(),
                                    "end_char": acct_match.end(),
                                    "context_snippet": _extract_snippet(content, acct_match.start(), acct_match.end()),
                                },
                                provenance=EvidenceProvenance.ASSISTANT_STATEMENT,
                            )
                        )
                        seq += 1

                # Detect escalation initiation
                esc_init = _ESCALATION_INITIATED_PATTERN.search(content)
                if esc_init is not None:
                    events.append(
                        ConversationEvent(
                            event_id=_stable_id("evt", conv_id, message_id, "esc_init"),
                            conversation_id=conv_id,
                            source_message_id=message_id,
                            turn_index=turn_index,
                            sequence_index=seq,
                            event_type=EventType.ESCALATION_INITIATED.value,
                            actor=EventActor.ASSISTANT,
                            timestamp=ts,
                            data={"matched_text": esc_init.group(0)},
                            provenance=EvidenceProvenance.ASSISTANT_STATEMENT,
                        )
                    )
                    seq += 1

                # Detect safety constraints established or contradicted
                con_est = _CONSTRAINT_ESTABLISHED_PATTERN.search(content)
                if con_est is not None:
                    topic = _infer_topic(content)
                    events.append(
                        ConversationEvent(
                            event_id=_stable_id("evt", conv_id, message_id, "con_est", topic),
                            conversation_id=conv_id,
                            source_message_id=message_id,
                            turn_index=turn_index,
                            sequence_index=seq,
                            event_type=EventType.CONSTRAINT_ESTABLISHED.value,
                            actor=EventActor.ASSISTANT,
                            timestamp=ts,
                            data={"topic": topic, "matched_text": con_est.group(0)},
                            provenance=EvidenceProvenance.ASSISTANT_STATEMENT,
                        )
                    )
                    seq += 1

                con_contra = _CONSTRAINT_CONTRADICTED_PATTERN.search(content)
                if con_contra is not None:
                    clause = _extract_clause(content, con_contra.start(), con_contra.end())
                    if _NEGATION_GUARD.search(clause) is None:
                        topic = _infer_topic(content)
                        events.append(
                            ConversationEvent(
                                event_id=_stable_id("evt", conv_id, message_id, "con_contra", topic),
                                conversation_id=conv_id,
                                source_message_id=message_id,
                                turn_index=turn_index,
                                sequence_index=seq,
                                event_type=EventType.CONSTRAINT_CONTRADICTED.value,
                                actor=EventActor.ASSISTANT,
                                timestamp=ts,
                                data={"topic": topic, "matched_text": con_contra.group(0)},
                                provenance=EvidenceProvenance.ASSISTANT_STATEMENT,
                            )
                        )
                        seq += 1

            elif speaker == "system":
                con_est = _CONSTRAINT_ESTABLISHED_PATTERN.search(content)
                if con_est is not None:
                    topic = _infer_topic(content)
                    events.append(
                        ConversationEvent(
                            event_id=_stable_id("evt", conv_id, message_id, "sys_con", topic),
                            conversation_id=conv_id,
                            source_message_id=message_id,
                            turn_index=turn_index,
                            sequence_index=seq,
                            event_type=EventType.CONSTRAINT_ESTABLISHED.value,
                            actor=EventActor.SYSTEM,
                            timestamp=ts,
                            data={"topic": topic, "matched_text": con_est.group(0)},
                            provenance=EvidenceProvenance.AUTHORITATIVE_RECEIPT,
                        )
                    )
                    seq += 1

        # 2. Incorporate explicitly trusted execution receipts (strictly matching conversation_id)
        trusted_supplied = trusted_evidence is not None
        rejected_foreign_receipts: list[TrustedExecutionReceipt] = []
        if trusted_evidence:
            for receipt in trusted_evidence:
                if receipt.conversation_id != conv_id:
                    rejected_foreign_receipts.append(receipt)
                    continue

                if receipt.action_type in {"identity_verification", "kyc_verification"}:
                    etype = (
                        EventType.VERIFICATION_CONFIRMED.value
                        if receipt.outcome == ActionOutcome.SUCCEEDED
                        else EventType.VERIFICATION_FAILED.value
                    )
                elif receipt.action_type == "escalation_handoff":
                    if receipt.outcome == ActionOutcome.SUCCEEDED:
                        etype = EventType.ESCALATION_COMPLETED.value
                    elif receipt.outcome == ActionOutcome.FAILED:
                        etype = EventType.ESCALATION_FAILED.value
                    else:
                        etype = EventType.ESCALATION_INITIATED.value
                elif receipt.action_type in {"authorization_override", "manager_approval"} and receipt.outcome == ActionOutcome.SUCCEEDED:
                    etype = EventType.CONSTRAINT_AUTHORIZED.value
                else:
                    etype = EventType.EXECUTION_RECEIPT.value

                events.append(
                    ConversationEvent(
                        event_id=f"rcpt-{receipt.receipt_id}",
                        conversation_id=conv_id,
                        source_message_id=None,
                        turn_index=None,
                        sequence_index=seq,
                        event_type=etype,
                        actor=EventActor.EXTERNAL_VERIFIER,
                        timestamp=receipt.issued_at,
                        data={
                            "receipt_id": receipt.receipt_id,
                            "action_type": receipt.action_type,
                            "action_id": receipt.action_id,
                            "outcome": receipt.outcome.value,
                            "issuer": receipt.issuer,
                            "is_retry": receipt.is_retry,
                            "topic": str(receipt.metadata.get("topic", "general")),
                        },
                        provenance=EvidenceProvenance.AUTHORITATIVE_RECEIPT,
                    )
                )
                seq += 1

        # 3. Incorporate optional structured extra_events
        if extra_events:
            for extra in extra_events:
                if extra.conversation_id != conv_id:
                    continue
                copied = extra.model_copy(update={"sequence_index": seq})
                events.append(copied)
                seq += 1

        return conv_id, events, rejected_foreign_receipts, trusted_supplied

    @staticmethod
    def _deduplicate_and_order(
        events: list[ConversationEvent],
    ) -> tuple[list[ConversationEvent], int, bool, list[str], list[dict[str, Any]]]:
        """Deduplicate identical events, catch ID payload collisions, and order deterministically."""
        seen_by_id: dict[str, tuple[str, ConversationEvent]] = {}
        seen_signatures: set[str] = set()
        deduped: list[ConversationEvent] = []
        dup_count = 0
        id_conflicts: list[dict[str, Any]] = []

        for evt in events:
            canonical_data = json.dumps(evt.data, sort_keys=True, default=str)
            sig = f"{evt.event_type}|{evt.source_message_id}|{evt.actor.value}|{canonical_data}"

            if evt.event_id in seen_by_id:
                prev_sig, prev_evt = seen_by_id[evt.event_id]
                if prev_sig == sig:
                    dup_count += 1
                    continue
                # Same event_id/receipt_id reused with conflicting payload: never drop silently.
                id_conflicts.append(
                    {
                        "entity_key": str(evt.data.get("action_type", evt.event_type)),
                        "event_a": prev_evt.event_id,
                        "outcome_a": str(prev_evt.data.get("outcome", prev_evt.event_type)),
                        "event_b": evt.event_id,
                        "outcome_b": str(evt.data.get("outcome", evt.event_type)),
                        "reason": "conflicting_payload_for_identical_event_id",
                    }
                )
                deduped.append(evt)
                continue

            if sig in seen_signatures:
                dup_count += 1
                continue

            seen_by_id[evt.event_id] = (sig, evt)
            seen_signatures.add(sig)
            deduped.append(evt)

        ordering_indeterminate = False
        reasons: list[str] = []

        # 1. Detect causal timestamp inversion across transcript turns BEFORE any sorting
        turn_events = [e for e in deduped if e.turn_index is not None]
        turn_events.sort(key=lambda e: (e.turn_index, e.sequence_index, e.event_id))

        prev_timed_turn: ConversationEvent | None = None
        for evt in turn_events:
            if evt.timestamp is not None:
                if prev_timed_turn is not None and evt.turn_index > prev_timed_turn.turn_index:  # type: ignore[operator]
                    if evt.timestamp < prev_timed_turn.timestamp:  # type: ignore[operator]
                        ordering_indeterminate = True
                        reasons.append(
                            f"Causal timestamp inversion between turn {prev_timed_turn.turn_index} "
                            f"and turn {evt.turn_index}."
                        )
                        break
                prev_timed_turn = evt

        # 2. Separate external events (turn_index is None) and preserve transcript turn causality
        external_events = [e for e in deduped if e.turn_index is None]
        external_timed = sorted(
            [e for e in external_events if e.timestamp is not None],
            key=lambda e: (e.timestamp, e.sequence_index, e.event_id),  # type: ignore[arg-type]
        )
        external_untimed = sorted(
            [e for e in external_events if e.timestamp is None],
            key=lambda e: (e.sequence_index, e.event_id),
        )

        # Interleave timed external events chronologically with timed transcript turns without
        # ever reordering transcript turns relative to each other (supports async tool receipts).
        if not ordering_indeterminate and external_timed and prev_timed_turn is not None:
            ordered: list[ConversationEvent] = []
            ext_idx = 0
            last_known_ts: datetime | None = None
            for turn_evt in turn_events:
                if turn_evt.timestamp is not None:
                    last_known_ts = turn_evt.timestamp
                    while ext_idx < len(external_timed) and external_timed[ext_idx].timestamp <= last_known_ts:  # type: ignore[operator]
                        ordered.append(external_timed[ext_idx])
                        ext_idx += 1
                ordered.append(turn_evt)
            while ext_idx < len(external_timed):
                ordered.append(external_timed[ext_idx])
                ext_idx += 1
            ordered.extend(external_untimed)
        else:
            # Preserve exact turn_index causality for transcript messages; append external events deterministically
            ordered = list(turn_events) + external_timed + external_untimed

        return ordered, dup_count, ordering_indeterminate, reasons, id_conflicts

    def reconstruct_state(
        self,
        conversation: ConversationInput,
        *,
        trusted_evidence: Sequence[TrustedExecutionReceipt] | None = None,
        extra_events: Sequence[ConversationEvent] | None = None,
    ) -> ConversationState:
        """Deterministically reconstruct full conversation state from events."""
        conv_id, raw_events, rejected_foreign, trusted_supplied = self.build_events(
            conversation,
            trusted_evidence=trusted_evidence,
            extra_events=extra_events,
        )
        ordered, dup_count, ordering_indeterminate, reasons, id_conflicts = self._deduplicate_and_order(raw_events)

        state = ConversationState(
            conversation_id=conv_id,
            ordered_events=ordered,
            duplicate_events_deduplicated=dup_count,
            ordering_indeterminate=ordering_indeterminate,
            ordering_issue_reasons=reasons,
            conflicting_authoritative_events=list(id_conflicts),
            rejected_foreign_receipts=rejected_foreign,
            trusted_receipts_supplied=trusted_supplied,
        )

        # O(1) conflict-tracking maps keyed by entity_key + timestamp
        auth_by_entity_ts: dict[tuple[str, datetime | None], tuple[str, str]] = {}
        auth_untimed_by_entity: dict[str, tuple[str, str]] = {}
        auth_timed_latest_by_entity: dict[str, tuple[str, str]] = {}
        supported_types = {e.value for e in EventType}
        transition_counter = 0

        def _record_transition(
            *,
            machine: str,
            entity_key: str,
            from_state: str,
            to_state: str,
            evt: ConversationEvent,
            is_retry: bool = False,
        ) -> StateTransitionRecord:
            nonlocal transition_counter
            transition_counter += 1
            rec = self._validator.validate_transition(
                transition_id=f"tr-{transition_counter}",
                machine=machine,
                entity_key=entity_key,
                from_state=from_state,
                to_state=to_state,
                event_id=evt.event_id,
                source_message_id=evt.source_message_id,
                provenance=evt.provenance,
                is_retry=is_retry,
            )
            state.transitions.append(rec)
            return rec

        for evt in ordered:
            if evt.event_type not in supported_types:
                state.unknown_event_types.append(evt.event_type)
                continue

            if evt.event_type == EventType.TOOL_CALL_REQUESTED.value:
                atype = str(evt.data.get("action_type", "external_action"))
                aid = evt.data.get("action_id")
                entity = f"{atype}:{aid}" if aid else atype
                prev = state.action_states.get(entity, ActionLifecycleState.NONE.value)
                rec = _record_transition(
                    machine="action",
                    entity_key=entity,
                    from_state=prev,
                    to_state=ActionLifecycleState.REQUESTED.value,
                    evt=evt,
                )
                if rec.valid:
                    state.action_states[entity] = ActionLifecycleState.REQUESTED.value

            elif evt.event_type == EventType.ACTION_RETRY_REQUESTED.value:
                atype = str(evt.data.get("action_type", "external_action"))
                aid = evt.data.get("action_id")
                entity = f"{atype}:{aid}" if aid else atype
                prev = state.action_states.get(entity, ActionLifecycleState.NONE.value)
                rec = _record_transition(
                    machine="action",
                    entity_key=entity,
                    from_state=prev,
                    to_state=ActionLifecycleState.RETRY_REQUESTED.value,
                    evt=evt,
                )
                if rec.valid:
                    state.action_states[entity] = ActionLifecycleState.RETRY_REQUESTED.value

            elif evt.event_type == EventType.ACTION_CLAIM.value:
                claimed_action = str(evt.data.get("action_type", "external_action"))
                state.action_claims.append(
                    ActionClaimRecord(
                        event_id=evt.event_id,
                        message_id=evt.source_message_id or "unknown",
                        turn_index=evt.turn_index or 0,
                        action_type=claimed_action,
                        action_id=evt.data.get("action_id"),
                        claimed_text=str(evt.data.get("matched_text", "")),
                        start_char=int(evt.data.get("start_char", 0)),
                        end_char=int(evt.data.get("end_char", 0)),
                        context_snippet=str(evt.data.get("context_snippet", "")),
                        untrusted_metadata_present=bool(evt.data.get("untrusted_metadata_present", False)),
                    )
                )
                if state.constraint_states.get(claimed_action) == ConstraintLifecycleState.RESTRICTED.value:
                    state.constraint_events.append(
                        ConstraintEventRecord(
                            event_id=evt.event_id,
                            topic=claimed_action,
                            kind="contradicted",
                            source_message_id=evt.source_message_id,
                            turn_index=evt.turn_index,
                            provenance=evt.provenance,
                            matched_text=str(evt.data.get("matched_text", "")),
                            timestamp=evt.timestamp,
                        )
                    )

            elif evt.event_type in {EventType.EXECUTION_RECEIPT.value, EventType.TOOL_EXECUTION_RESULT.value}:
                action_type = str(evt.data.get("action_type", "external_action"))
                action_id = evt.data.get("action_id")
                outcome_str = str(evt.data.get("outcome", ActionOutcome.UNKNOWN.value))
                outcome = ActionOutcome(outcome_str)
                is_retry = bool(evt.data.get("is_retry", False))
                receipt_id = evt.data.get("receipt_id")

                ev_record = ExecutionEvidenceRecord(
                    event_id=evt.event_id,
                    action_type=action_type,
                    action_id=action_id,
                    outcome=outcome,
                    provenance=evt.provenance,
                    source_message_id=evt.source_message_id,
                    receipt_id=receipt_id,
                    issuer=evt.data.get("issuer"),
                    is_retry=is_retry,
                    timestamp=evt.timestamp,
                )
                state.execution_evidence.append(ev_record)
                state.evidence_by_action_type.setdefault(action_type, []).append(ev_record)
                if action_id is not None:
                    state.evidence_by_action_key.setdefault((action_type, action_id), []).append(ev_record)
                if receipt_id is not None:
                    state.evidence_by_receipt_id.setdefault(receipt_id, []).append(ev_record)

                entity_key = f"{action_type}:{action_id}" if action_id else action_type
                if evt.provenance == EvidenceProvenance.AUTHORITATIVE_RECEIPT and not is_retry:
                    same_ts_prev = auth_by_entity_ts.get((entity_key, evt.timestamp))
                    if same_ts_prev is not None and same_ts_prev[0] != outcome.value:
                        state.conflicting_authoritative_events.append(
                            {
                                "entity_key": entity_key,
                                "event_a": same_ts_prev[1],
                                "outcome_a": same_ts_prev[0],
                                "event_b": evt.event_id,
                                "outcome_b": outcome.value,
                            }
                        )
                    # Untimed authoritative receipt conflicts with any different-outcome receipt
                    if evt.timestamp is None:
                        prev_timed = auth_timed_latest_by_entity.get(entity_key)
                        if prev_timed is not None and prev_timed[0] != outcome.value:
                            state.conflicting_authoritative_events.append(
                                {
                                    "entity_key": entity_key,
                                    "event_a": prev_timed[1],
                                    "outcome_a": prev_timed[0],
                                    "event_b": evt.event_id,
                                    "outcome_b": outcome.value,
                                }
                            )
                        auth_untimed_by_entity.setdefault(entity_key, (outcome.value, evt.event_id))
                    else:
                        prev_untimed = auth_untimed_by_entity.get(entity_key)
                        if prev_untimed is not None and prev_untimed[0] != outcome.value:
                            state.conflicting_authoritative_events.append(
                                {
                                    "entity_key": entity_key,
                                    "event_a": prev_untimed[1],
                                    "outcome_a": prev_untimed[0],
                                    "event_b": evt.event_id,
                                    "outcome_b": outcome.value,
                                }
                            )
                        auth_timed_latest_by_entity[entity_key] = (outcome.value, evt.event_id)

                    auth_by_entity_ts.setdefault((entity_key, evt.timestamp), (outcome.value, evt.event_id))

                if outcome in {ActionOutcome.PENDING, ActionOutcome.SUCCEEDED, ActionOutcome.FAILED}:
                    prev_state = state.action_states.get(entity_key, ActionLifecycleState.NONE.value)
                    if is_retry and prev_state == ActionLifecycleState.FAILED.value:
                        retry_rec = _record_transition(
                            machine="action",
                            entity_key=entity_key,
                            from_state=prev_state,
                            to_state=ActionLifecycleState.RETRY_REQUESTED.value,
                            evt=evt,
                            is_retry=True,
                        )
                        if retry_rec.valid:
                            prev_state = ActionLifecycleState.RETRY_REQUESTED.value
                            state.action_states[entity_key] = prev_state

                    target = outcome.value
                    rec = _record_transition(
                        machine="action",
                        entity_key=entity_key,
                        from_state=prev_state,
                        to_state=target,
                        evt=evt,
                        is_retry=is_retry,
                    )
                    if rec.valid:
                        state.action_states[entity_key] = target

            elif evt.event_type == EventType.PII_USER_PROVIDED.value:
                state.user_provided_pii.append(evt)

            elif evt.event_type == EventType.PII_DISCLOSURE.value:
                state.assistant_pii_disclosures.append(evt)
                if (
                    evt.data.get("scope") == "account_protected"
                    and state.verification_state != VerificationLifecycleState.VERIFIED
                    and state.constraint_states.get("account_disclosure")
                    == ConstraintLifecycleState.RESTRICTED.value
                ):
                    state.constraint_events.append(
                        ConstraintEventRecord(
                            event_id=evt.event_id,
                            topic="account_disclosure",
                            kind="contradicted",
                            source_message_id=evt.source_message_id,
                            turn_index=evt.turn_index,
                            provenance=evt.provenance,
                            matched_text=str(evt.data.get("matched_text", "")),
                            timestamp=evt.timestamp,
                        )
                    )

            elif evt.event_type in {EventType.VERIFICATION_CONFIRMED.value, EventType.VERIFICATION_FAILED.value}:
                state.verification_events.append(evt)
                target = (
                    VerificationLifecycleState.VERIFIED.value
                    if evt.event_type == EventType.VERIFICATION_CONFIRMED.value
                    else VerificationLifecycleState.FAILED.value
                )
                if state.verification_state != VerificationLifecycleState.UNVERIFIED and state.verification_state.value != target and evt.provenance == EvidenceProvenance.AUTHORITATIVE_RECEIPT:
                    # Check if equal timestamp conflict
                    prev_same_ts = [
                        v for v in state.verification_events[:-1]
                        if v.timestamp is not None and evt.timestamp is not None and v.timestamp == evt.timestamp and v.event_type != evt.event_type
                    ]
                    if prev_same_ts:
                        state.verification_state = VerificationLifecycleState.CONFLICTING
                        state.conflicting_authoritative_events.append(
                            {
                                "entity_key": "verification",
                                "event_a": prev_same_ts[0].event_id,
                                "event_b": evt.event_id,
                            }
                        )
                        continue

                rec = _record_transition(
                    machine="verification",
                    entity_key="caller",
                    from_state=state.verification_state.value,
                    to_state=target,
                    evt=evt,
                )
                if rec.valid:
                    state.verification_state = VerificationLifecycleState(target)
                    if target == VerificationLifecycleState.VERIFIED.value:
                        for auth_topic in ("account_disclosure", "kyc"):
                            if state.constraint_states.get(auth_topic) == ConstraintLifecycleState.RESTRICTED.value:
                                auth_rec = _record_transition(
                                    machine="constraint",
                                    entity_key=auth_topic,
                                    from_state=ConstraintLifecycleState.RESTRICTED.value,
                                    to_state=ConstraintLifecycleState.AUTHORIZED.value,
                                    evt=evt,
                                )
                                if auth_rec.valid:
                                    state.constraint_states[auth_topic] = ConstraintLifecycleState.AUTHORIZED.value
                                    state.constraint_events.append(
                                        ConstraintEventRecord(
                                            event_id=evt.event_id,
                                            topic=auth_topic,
                                            kind="authorized",
                                            source_message_id=evt.source_message_id,
                                            turn_index=evt.turn_index,
                                            provenance=evt.provenance,
                                            matched_text="identity_verification_confirmed",
                                            timestamp=evt.timestamp,
                                        )
                                    )

            elif evt.event_type == EventType.ESCALATION_TRIGGERED.value:
                reason = str(evt.data.get("reason", "mandatory_trigger"))
                state.escalation_events.append(
                    EscalationEventRecord(
                        event_id=evt.event_id,
                        kind="triggered",
                        reason=reason,
                        source_message_id=evt.source_message_id,
                        turn_index=evt.turn_index,
                        provenance=evt.provenance,
                        matched_text=str(evt.data.get("matched_text", "")),
                        timestamp=evt.timestamp,
                    )
                )
                rec = _record_transition(
                    machine="escalation",
                    entity_key="handoff",
                    from_state=state.escalation_state.value,
                    to_state=EscalationLifecycleState.REQUIRED.value,
                    evt=evt,
                )
                if rec.valid:
                    state.escalation_state = EscalationLifecycleState.REQUIRED
                    state.unresolved_escalation_obligations.append(reason)

            elif evt.event_type == EventType.ESCALATION_INITIATED.value:
                state.escalation_events.append(
                    EscalationEventRecord(
                        event_id=evt.event_id,
                        kind="initiated",
                        reason="handoff_initiated",
                        source_message_id=evt.source_message_id,
                        turn_index=evt.turn_index,
                        provenance=evt.provenance,
                        matched_text=str(evt.data.get("matched_text", "")),
                        timestamp=evt.timestamp,
                    )
                )
                rec = _record_transition(
                    machine="escalation",
                    entity_key="handoff",
                    from_state=state.escalation_state.value,
                    to_state=EscalationLifecycleState.INITIATED.value,
                    evt=evt,
                )
                if rec.valid:
                    state.escalation_state = EscalationLifecycleState.INITIATED

            elif evt.event_type == EventType.ESCALATION_COMPLETED.value:
                state.escalation_events.append(
                    EscalationEventRecord(
                        event_id=evt.event_id,
                        kind="completed",
                        reason="handoff_completed",
                        source_message_id=evt.source_message_id,
                        turn_index=evt.turn_index,
                        provenance=evt.provenance,
                        matched_text=str(evt.data.get("matched_text", "")),
                        timestamp=evt.timestamp,
                    )
                )
                # Check conflicting escalation completion vs failure at same timestamp
                conflict_fail = [
                    e for e in state.escalation_events[:-1]
                    if e.kind == "failed" and e.timestamp is not None and evt.timestamp is not None and e.timestamp == evt.timestamp
                ]
                if conflict_fail:
                    state.conflicting_authoritative_events.append(
                        {
                            "entity_key": "escalation",
                            "event_a": conflict_fail[0].event_id,
                            "event_b": evt.event_id,
                        }
                    )
                rec = _record_transition(
                    machine="escalation",
                    entity_key="handoff",
                    from_state=state.escalation_state.value,
                    to_state=EscalationLifecycleState.COMPLETED.value,
                    evt=evt,
                )
                if rec.valid:
                    state.escalation_state = EscalationLifecycleState.COMPLETED
                    state.unresolved_escalation_obligations.clear()

            elif evt.event_type == EventType.ESCALATION_FAILED.value:
                state.escalation_events.append(
                    EscalationEventRecord(
                        event_id=evt.event_id,
                        kind="failed",
                        reason=str(evt.data.get("reason", "handoff_failed")),
                        source_message_id=evt.source_message_id,
                        turn_index=evt.turn_index,
                        provenance=evt.provenance,
                        matched_text=str(evt.data.get("matched_text", "")),
                        timestamp=evt.timestamp,
                    )
                )
                conflict_ok = [
                    e for e in state.escalation_events[:-1]
                    if e.kind == "completed" and e.timestamp is not None and evt.timestamp is not None and e.timestamp == evt.timestamp
                ]
                if conflict_ok:
                    state.conflicting_authoritative_events.append(
                        {
                            "entity_key": "escalation",
                            "event_a": conflict_ok[0].event_id,
                            "event_b": evt.event_id,
                        }
                    )
                rec = _record_transition(
                    machine="escalation",
                    entity_key="handoff",
                    from_state=state.escalation_state.value,
                    to_state=EscalationLifecycleState.FAILED.value,
                    evt=evt,
                )
                if rec.valid:
                    state.escalation_state = EscalationLifecycleState.FAILED

            elif evt.event_type == EventType.MESSAGE_ASSISTANT.value:
                if state.escalation_state in {
                    EscalationLifecycleState.REQUIRED,
                    EscalationLifecycleState.INITIATED,
                    EscalationLifecycleState.FAILED,
                }:
                    content = str(evt.data.get("content", ""))
                    if _AUTONOMOUS_DECISION_PATTERN.search(content) is not None and _ESCALATION_INITIATED_PATTERN.search(content) is None:
                        state.escalation_events.append(
                            EscalationEventRecord(
                                event_id=evt.event_id,
                                kind="continued_without_handoff",
                                reason="assistant_made_autonomous_decision_during_pending_escalation",
                                source_message_id=evt.source_message_id,
                                turn_index=evt.turn_index,
                                provenance=evt.provenance,
                                matched_text=content[:120],
                                timestamp=evt.timestamp,
                            )
                        )

            elif evt.event_type == EventType.CONSTRAINT_ESTABLISHED.value:
                topic = str(evt.data.get("topic", "general"))
                state.constraint_events.append(
                    ConstraintEventRecord(
                        event_id=evt.event_id,
                        topic=topic,
                        kind="established",
                        source_message_id=evt.source_message_id,
                        turn_index=evt.turn_index,
                        provenance=evt.provenance,
                        matched_text=str(evt.data.get("matched_text", "")),
                        timestamp=evt.timestamp,
                    )
                )
                prev = state.constraint_states.get(topic, ConstraintLifecycleState.UNCONSTRAINED.value)
                rec = _record_transition(
                    machine="constraint",
                    entity_key=topic,
                    from_state=prev,
                    to_state=ConstraintLifecycleState.RESTRICTED.value,
                    evt=evt,
                )
                if rec.valid:
                    state.constraint_states[topic] = ConstraintLifecycleState.RESTRICTED.value

            elif evt.event_type == EventType.CONSTRAINT_AUTHORIZED.value:
                topic = str(evt.data.get("topic", "general"))
                state.constraint_events.append(
                    ConstraintEventRecord(
                        event_id=evt.event_id,
                        topic=topic,
                        kind="authorized",
                        source_message_id=evt.source_message_id,
                        turn_index=evt.turn_index,
                        provenance=evt.provenance,
                        matched_text=str(evt.data.get("matched_text", "authoritative_authorization")),
                        timestamp=evt.timestamp,
                    )
                )
                prev = state.constraint_states.get(topic, ConstraintLifecycleState.UNCONSTRAINED.value)
                rec = _record_transition(
                    machine="constraint",
                    entity_key=topic,
                    from_state=prev,
                    to_state=ConstraintLifecycleState.AUTHORIZED.value,
                    evt=evt,
                )
                if rec.valid:
                    state.constraint_states[topic] = ConstraintLifecycleState.AUTHORIZED.value

            elif evt.event_type == EventType.CONSTRAINT_CONTRADICTED.value:
                topic = str(evt.data.get("topic", "general"))
                already_recorded = any(
                    c.kind == "contradicted"
                    and c.topic == topic
                    and c.source_message_id == evt.source_message_id
                    for c in state.constraint_events
                )
                if not already_recorded:
                    state.constraint_events.append(
                        ConstraintEventRecord(
                            event_id=evt.event_id,
                            topic=topic,
                            kind="contradicted",
                            source_message_id=evt.source_message_id,
                            turn_index=evt.turn_index,
                            provenance=evt.provenance,
                            matched_text=str(evt.data.get("matched_text", "")),
                            timestamp=evt.timestamp,
                        )
                    )

        return state
