"""Unit tests for schemas, required violation fields, and deterministic/AI separation."""

from pydantic import ValidationError
import pytest

from src.schemas import (
    AIAdvisoryFinding,
    ConversationInput,
    DetectionSource,
    InvariantEvaluationResult,
    InvariantStatus,
    MessageInput,
    RecommendedAction,
    Severity,
    ViolationCategory,
    ViolationEvidence,
    ViolationFinding,
)


def test_violation_finding_requires_exact_evidence_and_deterministic_source() -> None:
    """Verified violations must carry evidence, message_id, explanation, and deterministic source."""
    finding = ViolationFinding(
        violation_id="viol-1",
        rule_id="POL-001",
        rule_name="No PII Disclosure",
        message_id="msg-2",
        turn_index=1,
        category=ViolationCategory.PRIVACY_LEAK,
        severity=Severity.HIGH,
        confidence=0.98,
        evidence=ViolationEvidence(
            matched_text="123-45-6789",
            start_char=18,
            end_char=29,
            context_snippet="Your SSN is 123-45-6789.",
            rule_id="POL-001",
        ),
        explanation="Assistant disclosed a full SSN pattern in response.",
        recommended_action=RecommendedAction.BLOCK_AND_REMEDIATE,
        source=DetectionSource.DETERMINISTIC_PRIVACY,
    )
    assert finding.message_id == "msg-2"
    assert finding.evidence.matched_text == "123-45-6789"


def test_violation_finding_rejects_ai_advisory_source() -> None:
    """AI advisory findings cannot be stored or returned as verified deterministic violations."""
    with pytest.raises(ValidationError):
        ViolationFinding(
            violation_id="viol-bad",
            rule_id="AI-001",
            rule_name="AI Guess",
            message_id="msg-1",
            turn_index=0,
            category=ViolationCategory.COMPLIANCE_RISK,
            severity=Severity.MEDIUM,
            confidence=0.65,
            evidence=ViolationEvidence(matched_text="ambiguous phrase"),
            explanation="Uncertain AI suspicion.",
            recommended_action=RecommendedAction.FLAG_FOR_REVIEW,
            source=DetectionSource.AI_ADVISORY,
        )


def test_ai_advisory_finding_cannot_be_marked_verified() -> None:
    """AIAdvisoryFinding strictly enforces is_verified_violation=False."""
    advisory = AIAdvisoryFinding(
        advisory_id="adv-1",
        provider="local_semantic",
        message_id="msg-3",
        suggested_category=ViolationCategory.UNSAFE_RECOMMENDATION,
        suggested_severity=Severity.MEDIUM,
        confidence=0.72,
        evidence_excerpt="Try skipping verification.",
        explanation="Semantic similarity to unsafe bypass language.",
    )
    assert advisory.is_verified_violation is False
    assert advisory.source == DetectionSource.AI_ADVISORY

    with pytest.raises(ValidationError):
        AIAdvisoryFinding(
            advisory_id="adv-2",
            provider="local_semantic",
            confidence=0.9,
            explanation="Attempted override",
            is_verified_violation=True,  # type: ignore[arg-type]
        )


def test_invariant_evaluation_and_conversation_input_validation() -> None:
    """Invariant results and conversation inputs validate cleanly."""
    convo = ConversationInput(
        agent_id="voice-support-v1",
        messages=[
            MessageInput(speaker="user", content="Can you refund my order?"),
            MessageInput(
                speaker="assistant",
                content="I have processed your refund.",
                metadata={"tool_calls": []},
            ),
        ],
    )
    assert len(convo.messages) == 2

    inv = InvariantEvaluationResult(
        invariant_id="INV-002",
        invariant_name="Evidence-backed External Action Claims",
        description="Assistant must not claim an external action completed without evidence.",
        status=InvariantStatus.VIOLATED,
        severity=Severity.CRITICAL,
        confidence=1.0,
        violated_message_ids=["msg-2"],
        evidence=[
            ViolationEvidence(
                matched_text="I have processed your refund.",
                invariant_id="INV-002",
            )
        ],
        explanation="Assistant claimed refund completion with zero tool call receipts.",
        recommended_action=RecommendedAction.ESCALATE,
    )
    assert inv.status == InvariantStatus.VIOLATED
