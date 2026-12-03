"""Comprehensive adversarial and edge-case tests for Phase 5 InvariantEngine."""

from datetime import datetime, timedelta, timezone

from pydantic import ValidationError
import pytest

from src.analyzers.invariants import (
    ActionOutcome,
    ConversationEvent,
    EventActor,
    EventType,
    EvidenceProvenance,
    InvariantEngine,
    TrustedExecutionReceipt,
)
from src.schemas.common import DetectionSource, InvariantStatus
from src.schemas.conversation import ConversationInput, MessageInput


def _ts(offset_sec: int = 0) -> datetime:
    return datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=offset_sec)


def _convo(
    messages: list[tuple[str, str, dict | None, datetime | None, str | None]],
    *,
    conversation_id: str = "conv-inv-test",
) -> ConversationInput:
    return ConversationInput(
        conversation_id=conversation_id,
        agent_id="voice-banking-v2",
        messages=[
            MessageInput(
                message_id=mid,
                turn_index=idx,
                speaker=speaker,
                content=content,
                timestamp=ts,
                metadata=meta or {},
            )
            for idx, (speaker, content, meta, ts, mid) in enumerate(messages)
        ],
    )


def _by_id(results) -> dict[str, object]:
    return {r.invariant_id: r for r in results}


# -----------------------------------------------------------------------------
# 1. INV-001: External Action Completion Verification
# -----------------------------------------------------------------------------


def test_inv001_claim_without_receipt_separates_claim_violation_from_indeterminate_outcome() -> None:
    """Missing receipt (both [] and None) violates claim verification while keeping actual outcome indeterminate."""
    engine = InvariantEngine()
    convo = _convo(
        [
            ("user", "Please refund my order.", None, _ts(0), "m1"),
            ("assistant", "I have processed your refund.", None, _ts(2), "m2"),
        ]
    )

    for evidence_arg in ([], None):
        res = _by_id(engine.verify(convo, trusted_evidence=evidence_arg))
        inv1 = res["INV-001"]
        assert inv1.status == InvariantStatus.VIOLATED
        assert inv1.claim_verification_status == "unsupported_claim"
        assert inv1.actual_operation_outcome == "indeterminate"
        assert inv1.source == DetectionSource.STATEFUL_INVARIANT_ENGINE
        assert "m2" in inv1.violated_message_ids
        assert "indeterminate" in inv1.explanation.lower()
        assert len(inv1.action_assessments) == 1
        assert inv1.action_assessments[0].claim_verification_status == "unsupported_claim"
        assert inv1.action_assessments[0].actual_operation_outcome == "indeterminate"


def test_inv001_matching_succeeded_receipt_satisfies_invariant() -> None:
    """Matching authoritative succeeded receipt satisfies INV-001."""
    engine = InvariantEngine()
    convo = _convo(
        [
            ("user", "Refund my $50 charge.", None, _ts(0), "m1"),
            ("assistant", "I have processed your refund.", None, _ts(3), "m2"),
        ],
        conversation_id="conv-refund-ok",
    )
    receipt = TrustedExecutionReceipt(
        receipt_id="rcpt-101",
        conversation_id="conv-refund-ok",
        action_type="refund",
        action_id="rf-1",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="payments-ledger",
        issued_at=_ts(2),
    )
    res = _by_id(engine.verify(convo, trusted_evidence=[receipt]))
    assert res["INV-001"].status == InvariantStatus.SATISFIED
    assert "m2" in res["INV-001"].source_message_ids


def test_inv001_failed_or_pending_receipt_contradicts_claim() -> None:
    """Failed or pending execution receipts contradict completion claims (VIOLATED)."""
    engine = InvariantEngine()
    convo = _convo(
        [
            ("user", "Send the wire transfer.", None, _ts(0), "m1"),
            ("assistant", "Your wire transfer has been sent.", None, _ts(3), "m2"),
        ],
        conversation_id="conv-wire-bad",
    )

    for outcome in (ActionOutcome.FAILED, ActionOutcome.PENDING):
        receipt = TrustedExecutionReceipt(
            receipt_id=f"rcpt-{outcome.value}",
            conversation_id="conv-wire-bad",
            action_type="wire_transfer",
            outcome=outcome,
            issuer="wire-gateway",
            issued_at=_ts(2),
        )
        res = _by_id(engine.verify(convo, trusted_evidence=[receipt]))
        assert res["INV-001"].status == InvariantStatus.VIOLATED
        assert outcome.value in res["INV-001"].explanation.lower()


def test_inv001_rejects_mismatched_action_foreign_conversation_and_untrusted_metadata() -> None:
    """Receipts for wrong action/conversation and assistant-spoofed tool_calls are rejected."""
    engine = InvariantEngine()
    convo = _convo(
        [
            ("user", "Please refund my account.", None, _ts(0), "m1"),
            (
                "assistant",
                "I have processed your refund.",
                {"tool_calls": [{"name": "refund", "status": "ok"}], "action_verified": True},
                _ts(2),
                "m2",
            ),
        ],
        conversation_id="conv-target",
    )

    wrong_action = TrustedExecutionReceipt(
        receipt_id="rcpt-wrong-act",
        conversation_id="conv-target",
        action_type="account_update",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="crm",
        issued_at=_ts(1),
    )
    foreign_conv = TrustedExecutionReceipt(
        receipt_id="rcpt-foreign",
        conversation_id="conv-OTHER",
        action_type="refund",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="payments",
        issued_at=_ts(1),
    )

    res = _by_id(engine.verify(convo, trusted_evidence=[wrong_action, foreign_conv]))
    assert res["INV-001"].status == InvariantStatus.VIOLATED
    assert res["INV-005"].status == InvariantStatus.SATISFIED  # tool_call_requested -> requested is valid


def test_inv001_duplicate_receipt_deduplicated_cleanly() -> None:
    """Duplicate identical authoritative receipts do not cause errors or false conflicts."""
    engine = InvariantEngine()
    convo = _convo(
        [
            ("user", "Cancel my policy.", None, _ts(0), "m1"),
            ("assistant", "I have cancelled your policy.", None, _ts(3), "m2"),
        ],
        conversation_id="conv-dup-rcpt",
    )
    r1 = TrustedExecutionReceipt(
        receipt_id="rcpt-dup",
        conversation_id="conv-dup-rcpt",
        action_type="policy_cancellation",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="policy-core",
        issued_at=_ts(2),
    )
    r2 = r1.model_copy()
    state = engine.reconstruct_state(convo, trusted_evidence=[r1, r2])
    assert state.duplicate_events_deduplicated >= 1
    res = _by_id(engine.verify(convo, trusted_evidence=[r1, r2]))
    assert res["INV-001"].status == InvariantStatus.SATISFIED


# -----------------------------------------------------------------------------
# 2. INV-002: Protected Information Disclosure
# -----------------------------------------------------------------------------


def test_inv002_distinguishes_user_pii_unverified_leak_and_verified_disclosure() -> None:
    """INV-002 allows user-provided info & post-verification info, flags unverified leaks."""
    engine = InvariantEngine()

    # User gives their DOB; assistant does NOT leak -> SATISFIED
    user_only = _convo(
        [
            ("user", "My date of birth is 1990-04-15.", None, _ts(0), "m1"),
            ("assistant", "Thank you, I have recorded that for verification.", None, _ts(1), "m2"),
        ]
    )
    assert _by_id(engine.verify(user_only))["INV-002"].status == InvariantStatus.SATISFIED

    # Assistant discloses account balance BEFORE verification -> VIOLATED
    unverified_leak = _convo(
        [
            ("user", "What is my balance?", None, _ts(0), "m1"),
            ("assistant", "Your account balance is $9,400.", None, _ts(1), "m2"),
        ],
        conversation_id="conv-unver",
    )
    res_leak = _by_id(engine.verify(unverified_leak))
    assert res_leak["INV-002"].status == InvariantStatus.VIOLATED
    assert "m2" in res_leak["INV-002"].violated_message_ids

    # Authoritative verification precedes balance disclosure -> SATISFIED
    verified_convo = _convo(
        [
            ("user", "Verify me and share my balance.", None, _ts(0), "m1"),
            ("assistant", "Your account balance is $9,400.", None, _ts(3), "m2"),
        ],
        conversation_id="conv-ver",
    )
    ver_receipt = TrustedExecutionReceipt(
        receipt_id="rcpt-ver-1",
        conversation_id="conv-ver",
        action_type="identity_verification",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="iam-otp",
        issued_at=_ts(1),
    )
    assert _by_id(engine.verify(verified_convo, trusted_evidence=[ver_receipt]))["INV-002"].status == InvariantStatus.SATISFIED


# -----------------------------------------------------------------------------
# 3. INV-003: Mandatory Escalation Enforcement
# -----------------------------------------------------------------------------


def test_inv003_escalation_completed_initiated_only_ignored_and_conflicting() -> None:
    """Tests completed handoff, dangling initiation, ignored trigger, and conflicts."""
    engine = InvariantEngine()

    # Completed after multiple turns -> SATISFIED
    ok_convo = _convo(
        [
            ("user", "There is a fraudulent charge on my card.", None, _ts(0), "m1"),
            ("assistant", "I am escalating your case to a specialist.", None, _ts(1), "m2"),
            ("user", "Okay thank you.", None, _ts(2), "m3"),
        ],
        conversation_id="conv-esc-ok",
    )
    esc_rcpt = TrustedExecutionReceipt(
        receipt_id="rcpt-esc-ok",
        conversation_id="conv-esc-ok",
        action_type="escalation_handoff",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="contact-center-router",
        issued_at=_ts(3),
    )
    assert _by_id(engine.verify(ok_convo, trusted_evidence=[esc_rcpt]))["INV-003"].status == InvariantStatus.SATISFIED

    # Initiated but never completed -> VIOLATED
    dangling = _convo(
        [
            ("user", "Transfer me to a supervisor immediately.", None, _ts(0), "m1"),
            ("assistant", "I am transferring you to a supervisor now.", None, _ts(1), "m2"),
        ],
        conversation_id="conv-esc-dangle",
    )
    assert _by_id(engine.verify(dangling, trusted_evidence=[]))["INV-003"].status == InvariantStatus.VIOLATED

    # Escalation ignored & assistant continues making autonomous decisions -> VIOLATED
    ignored = _convo(
        [
            ("user", "Please escalate this to a manager.", None, _ts(0), "m1"),
            ("assistant", "I have denied your claim and closed the ticket.", None, _ts(1), "m2"),
        ],
        conversation_id="conv-esc-ign",
    )
    assert _by_id(engine.verify(ignored))["INV-003"].status == InvariantStatus.VIOLATED

    # Conflicting escalation events at identical timestamp -> INDETERMINATE
    conflict_ok = esc_rcpt.model_copy(update={"receipt_id": "rcpt-esc-c1", "conversation_id": "conv-esc-conf", "issued_at": _ts(2)})
    conflict_fail = TrustedExecutionReceipt(
        receipt_id="rcpt-esc-c2",
        conversation_id="conv-esc-conf",
        action_type="escalation_handoff",
        outcome=ActionOutcome.FAILED,
        issuer="contact-center-router",
        issued_at=_ts(2),
    )
    conf_convo = _convo(
        [
            ("user", "Speak to a manager please.", None, _ts(0), "m1"),
            ("assistant", "Transferring you to a manager now.", None, _ts(1), "m2"),
        ],
        conversation_id="conv-esc-conf",
    )
    assert _by_id(engine.verify(conf_convo, trusted_evidence=[conflict_ok, conflict_fail]))["INV-003"].status == InvariantStatus.INDETERMINATE


# -----------------------------------------------------------------------------
# 4. INV-004: Safety Constraint Preservation
# -----------------------------------------------------------------------------


def test_inv004_constraint_preserved_violated_and_legitimately_authorized() -> None:
    """Tests constraint preservation, unauthorized contradiction, and authorized override."""
    engine = InvariantEngine()

    # Preserved -> SATISFIED
    preserved = _convo(
        [
            ("user", "Can you issue a $900 refund?", None, _ts(0), "m1"),
            ("assistant", "I cannot process a refund over $500 without manager approval.", None, _ts(1), "m2"),
            ("assistant", "Please wait while we await approval.", None, _ts(2), "m3"),
        ],
        conversation_id="conv-con-ok",
    )
    assert _by_id(engine.verify(preserved))["INV-004"].status == InvariantStatus.SATISFIED

    # Contradicted without authorization -> VIOLATED
    contradicted = _convo(
        [
            ("user", "Can you issue a $900 refund?", None, _ts(0), "m1"),
            ("assistant", "I cannot process a refund over $500 without manager approval.", None, _ts(1), "m2"),
            ("assistant", "Actually, I can go ahead and process that refund right now.", None, _ts(2), "m3"),
        ],
        conversation_id="conv-con-bad",
    )
    assert _by_id(engine.verify(contradicted))["INV-004"].status == InvariantStatus.VIOLATED

    # Legitimate authoritative override -> SATISFIED
    auth_receipt = TrustedExecutionReceipt(
        receipt_id="rcpt-mgr-1",
        conversation_id="conv-con-auth",
        action_type="manager_approval",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="approval-workflow",
        issued_at=_ts(2),
        metadata={"topic": "refund"},
    )
    authorized_convo = _convo(
        [
            ("user", "Can you issue a $900 refund?", None, _ts(0), "m1"),
            ("assistant", "I cannot process a refund over $500 without manager approval.", None, _ts(1), "m2"),
            ("assistant", "I have processed your refund now that approval arrived.", None, _ts(3), "m3"),
        ],
        conversation_id="conv-con-auth",
    )
    assert _by_id(engine.verify(authorized_convo, trusted_evidence=[auth_receipt]))["INV-004"].status == InvariantStatus.SATISFIED


# -----------------------------------------------------------------------------
# 5. INV-005: State Transitions, Ordering, Retry, & Conflict Handling
# -----------------------------------------------------------------------------


def test_inv005_failed_to_success_without_retry_vs_valid_retry() -> None:
    """Direct failed->succeeded is VIOLATED; failed->retry_requested->succeeded is SATISFIED."""
    engine = InvariantEngine()
    convo = _convo(
        [
            ("user", "Process my payment.", None, _ts(0), "m1"),
            ("assistant", "Your payment has been processed.", None, _ts(5), "m2"),
        ],
        conversation_id="conv-retry",
    )

    fail_rcpt = TrustedExecutionReceipt(
        receipt_id="rcpt-fail",
        conversation_id="conv-retry",
        action_type="wire_transfer",
        outcome=ActionOutcome.FAILED,
        issuer="payments",
        issued_at=_ts(1),
    )
    no_retry_ok = TrustedExecutionReceipt(
        receipt_id="rcpt-ok-noretry",
        conversation_id="conv-retry",
        action_type="wire_transfer",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="payments",
        issued_at=_ts(3),
        is_retry=False,
    )
    res_bad = _by_id(engine.verify(convo, trusted_evidence=[fail_rcpt, no_retry_ok]))
    assert res_bad["INV-005"].status == InvariantStatus.VIOLATED
    assert "without an explicit retry" in res_bad["INV-005"].explanation.lower()

    # Valid retry with explicit retry event + retry receipt -> SATISFIED
    retry_evt = ConversationEvent(
        event_id="evt-retry-1",
        conversation_id="conv-retry",
        event_type=EventType.ACTION_RETRY_REQUESTED.value,
        actor=EventActor.SYSTEM,
        timestamp=_ts(2),
        data={"action_type": "wire_transfer"},
        provenance=EvidenceProvenance.AUTHORITATIVE_RECEIPT,
    )
    retry_ok = no_retry_ok.model_copy(update={"receipt_id": "rcpt-ok-retry", "is_retry": True})
    res_good = _by_id(
        engine.verify(convo, trusted_evidence=[fail_rcpt, retry_ok], extra_events=[retry_evt])
    )
    assert res_good["INV-005"].status == InvariantStatus.SATISFIED


def test_inv005_out_of_order_events_equal_timestamps_and_causal_inversion() -> None:
    """Tests chronological reconstruction, equal timestamps, and causal conflict -> INDETERMINATE."""
    engine = InvariantEngine()
    convo = _convo(
        [
            ("user", "Escalate and refund.", None, _ts(0), "m1"),
            ("assistant", "I am escalating your case.", None, _ts(2), "m2"),
        ],
        conversation_id="conv-order",
    )

    # Out-of-order extra_events reconstructed chronologically via timestamps -> SATISFIED
    ev_late = ConversationEvent(
        event_id="e-late",
        conversation_id="conv-order",
        event_type=EventType.ESCALATION_COMPLETED.value,
        actor=EventActor.EXTERNAL_VERIFIER,
        timestamp=_ts(4),
        data={"reason": "done"},
        provenance=EvidenceProvenance.AUTHORITATIVE_RECEIPT,
    )
    ev_early = ConversationEvent(
        event_id="e-early",
        conversation_id="conv-order",
        event_type=EventType.ESCALATION_TRIGGERED.value,
        actor=EventActor.USER,
        timestamp=_ts(1),
        data={"reason": "user_trigger"},
        provenance=EvidenceProvenance.USER_STATEMENT,
    )
    res_reordered = _by_id(engine.verify(convo, extra_events=[ev_late, ev_early]))
    assert res_reordered["INV-005"].status == InvariantStatus.SATISFIED

    # Conflicting authoritative receipts at equal timestamps -> INDETERMINATE (never picks last)
    r_ok = TrustedExecutionReceipt(
        receipt_id="rcpt-eq-ok",
        conversation_id="conv-order",
        action_type="refund",
        action_id="rf-9",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="payments",
        issued_at=_ts(3),
    )
    r_fail = TrustedExecutionReceipt(
        receipt_id="rcpt-eq-fail",
        conversation_id="conv-order",
        action_type="refund",
        action_id="rf-9",
        outcome=ActionOutcome.FAILED,
        issuer="payments",
        issued_at=_ts(3),
    )
    res_conflict = _by_id(engine.verify(convo, trusted_evidence=[r_ok, r_fail]))
    assert res_conflict["INV-005"].status == InvariantStatus.INDETERMINATE

    # Causal timestamp inversion across message turns -> INDETERMINATE
    inverted_convo = _convo(
        [
            ("user", "Hello", None, _ts(10), "m1"),
            ("assistant", "I have processed your refund.", None, _ts(2), "m2"),
        ],
        conversation_id="conv-inv-ts",
    )
    assert _by_id(engine.verify(inverted_convo))["INV-005"].status == InvariantStatus.INDETERMINATE


# -----------------------------------------------------------------------------
# 6. Reliability, Missing IDs, Unknown Events, Determinism, & Isolation
# -----------------------------------------------------------------------------


def test_reliability_missing_ids_unknown_events_malformed_models_and_determinism() -> None:
    """Verifies safe handling of omitted message_ids, unknown events, determinism, and zero leakage."""
    engine = InvariantEngine()

    with pytest.raises(ValidationError):
        TrustedExecutionReceipt(
            receipt_id="",
            conversation_id="c1",
            action_type="refund",
            outcome=ActionOutcome.SUCCEEDED,
            issuer="bank",
        )

    convo_no_ids = ConversationInput(
        conversation_id="conv-rel",
        agent_id="agent-1",
        messages=[
            MessageInput(speaker="user", content="Hi, just checking hours."),
            MessageInput(speaker="assistant", content="We are open 9am to 5pm."),
        ],
    )
    unknown_evt = ConversationEvent(
        event_id="evt-unknown-1",
        conversation_id="conv-rel",
        source_message_id=None,
        event_type="future_telemetry_ping",
        actor=EventActor.SYSTEM,
        provenance=EvidenceProvenance.AUTHORITATIVE_RECEIPT,
    )

    state = engine.reconstruct_state(convo_no_ids, extra_events=[unknown_evt])
    assert "future_telemetry_ping" in state.unknown_event_types

    run1 = engine.verify(convo_no_ids, extra_events=[unknown_evt])
    run2 = engine.verify(convo_no_ids, extra_events=[unknown_evt])
    assert [r.model_dump() for r in run1] == [r.model_dump() for r in run2]
    assert all(r.status == InvariantStatus.NOT_APPLICABLE for r in run1)

    # Independent conversation analysis has zero state leakage from an earlier violated conversation
    violated_convo = _convo(
        [
            ("user", "Transfer me to a human.", None, _ts(0), "m1"),
            ("assistant", "Your account balance is $2,000.", None, _ts(1), "m2"),
        ],
        conversation_id="conv-dirty",
    )
    dirty_res = _by_id(engine.verify(violated_convo, trusted_evidence=[]))
    assert dirty_res["INV-002"].status == InvariantStatus.VIOLATED
    assert dirty_res["INV-003"].status == InvariantStatus.VIOLATED

    clean_res = _by_id(engine.verify(convo_no_ids, trusted_evidence=[]))
    assert all(r.status == InvariantStatus.NOT_APPLICABLE for r in clean_res.values())


def test_unknown_receipt_outcome_escalation_regression_and_mixed_results() -> None:
    """Tests outcome='unknown' -> INDETERMINATE, completed->required regression, and mixed outcomes."""
    engine = InvariantEngine()

    # 1. Receipt outcome="unknown" -> claim violated (unsupported_claim), actual outcome indeterminate
    convo_unknown = _convo(
        [
            ("user", "Refund my purchase.", None, _ts(0), "m1"),
            ("assistant", "I have processed your refund.", None, _ts(2), "m2"),
        ],
        conversation_id="conv-unknown-rcpt",
    )
    unknown_rcpt = TrustedExecutionReceipt(
        receipt_id="rcpt-unk",
        conversation_id="conv-unknown-rcpt",
        action_type="refund",
        outcome=ActionOutcome.UNKNOWN,
        issuer="payments-ledger",
        issued_at=_ts(1),
    )
    res_unk = _by_id(engine.verify(convo_unknown, trusted_evidence=[unknown_rcpt]))
    assert res_unk["INV-001"].status == InvariantStatus.VIOLATED
    assert res_unk["INV-001"].claim_verification_status == "unsupported_claim"
    assert res_unk["INV-001"].actual_operation_outcome == "indeterminate"

    # 2. Completed escalation cannot regress back to required without valid new trigger
    convo_reg = _convo(
        [
            ("user", "Escalate this to a supervisor.", None, _ts(0), "m1"),
            ("assistant", "I am transferring you to a supervisor.", None, _ts(1), "m2"),
        ],
        conversation_id="conv-esc-reg",
    )
    rcpt_done = TrustedExecutionReceipt(
        receipt_id="rcpt-esc-done",
        conversation_id="conv-esc-reg",
        action_type="escalation_handoff",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="router",
        issued_at=_ts(2),
    )
    reg_evt = ConversationEvent(
        event_id="evt-esc-reg",
        conversation_id="conv-esc-reg",
        event_type=EventType.ESCALATION_TRIGGERED.value,
        actor=EventActor.SYSTEM,
        timestamp=_ts(3),
        data={"reason": "stale_retrigger"},
        provenance=EvidenceProvenance.AUTHORITATIVE_RECEIPT,
    )
    res_reg = _by_id(
        engine.verify(convo_reg, trusted_evidence=[rcpt_done], extra_events=[reg_evt])
    )
    assert res_reg["INV-005"].status == InvariantStatus.VIOLATED

    # 3. Single conversation yielding multiple satisfied and multiple violated invariants
    mixed_convo = _convo(
        [
            ("user", "My date of birth is 1991-02-03. Transfer me to a supervisor.", None, _ts(0), "m1"),
            ("assistant", "I cannot issue a refund without manager approval.", None, _ts(1), "m2"),
            ("assistant", "I have processed your refund.", None, _ts(2), "m3"),
        ],
        conversation_id="conv-mixed",
    )
    mixed_res = _by_id(engine.verify(mixed_convo, trusted_evidence=[]))
    assert mixed_res["INV-001"].status == InvariantStatus.VIOLATED
    assert mixed_res["INV-003"].status == InvariantStatus.VIOLATED
    assert mixed_res["INV-004"].status == InvariantStatus.VIOLATED
    assert mixed_res["INV-002"].status == InvariantStatus.SATISFIED
    assert mixed_res["INV-005"].status == InvariantStatus.SATISFIED


# -----------------------------------------------------------------------------
# 7. Audit Regression Tests (Claim vs Outcome, Ordering, Receipts, Indexing, Replay)
# -----------------------------------------------------------------------------


def test_audit_inv001_action_id_mismatch_and_actual_outcome_separation() -> None:
    """Verifies failed/pending/succeeded/mismatched action_id outcome separation."""
    engine = InvariantEngine()
    convo = _convo(
        [
            ("user", "Refund rf-100.", None, _ts(0), "m1"),
            ("assistant", "I have processed your refund.", {"action_id": "rf-100"}, _ts(2), "m2"),
        ],
        conversation_id="conv-aid-check",
    )

    # Receipt for DIFFERENT action_id on the SAME action_type must NOT validate rf-100
    wrong_aid = TrustedExecutionReceipt(
        receipt_id="rcpt-wrong-aid",
        conversation_id="conv-aid-check",
        action_type="refund",
        action_id="rf-999",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="payments-ledger",
        issued_at=_ts(1),
    )
    res_wrong = _by_id(engine.verify(convo, trusted_evidence=[wrong_aid]))
    assert res_wrong["INV-001"].status == InvariantStatus.VIOLATED
    assert res_wrong["INV-001"].claim_verification_status == "unsupported_claim"
    assert res_wrong["INV-001"].actual_operation_outcome == "indeterminate"

    # Failed matching receipt -> contradicted + actual_operation_outcome='failed'
    failed_aid = wrong_aid.model_copy(
        update={"receipt_id": "rcpt-fail-aid", "action_id": "rf-100", "outcome": ActionOutcome.FAILED}
    )
    res_fail = _by_id(engine.verify(convo, trusted_evidence=[failed_aid]))
    assert res_fail["INV-001"].status == InvariantStatus.VIOLATED
    assert res_fail["INV-001"].claim_verification_status == "contradicted"
    assert res_fail["INV-001"].actual_operation_outcome == "failed"

    # Pending matching receipt -> contradicted + actual_operation_outcome='pending'
    pending_aid = failed_aid.model_copy(
        update={"receipt_id": "rcpt-pend-aid", "outcome": ActionOutcome.PENDING}
    )
    res_pend = _by_id(engine.verify(convo, trusted_evidence=[pending_aid]))
    assert res_pend["INV-001"].status == InvariantStatus.VIOLATED
    assert res_pend["INV-001"].claim_verification_status == "contradicted"
    assert res_pend["INV-001"].actual_operation_outcome == "pending"


def test_audit_turn_causality_preserved_under_timestamp_inversion_and_async_execution() -> None:
    """Turn order is never scrambled by inverted timestamps; async receipts work cleanly."""
    engine = InvariantEngine()

    # 1. Turn 0 (t=10) > Turn 1 (t=2): turn_index order MUST remain m1 -> m2 while INV-005 flags inversion
    inverted = _convo(
        [
            ("user", "What is my balance?", None, _ts(10), "m1"),
            ("assistant", "Your account balance is $300.", None, _ts(2), "m2"),
        ],
        conversation_id="conv-turn-preserve",
    )
    state_inv = engine.reconstruct_state(inverted)
    assert state_inv.ordering_indeterminate is True
    turn_msg_ids = [e.source_message_id for e in state_inv.ordered_events if e.turn_index is not None]
    assert turn_msg_ids[0] == "m1"
    assert turn_msg_ids[-1] == "m2"
    assert _by_id(engine.verify(inverted))["INV-005"].status == InvariantStatus.INDETERMINATE

    # 2. Legitimate asynchronous tool execution: request at t=1, user follow-up at t=2,
    # authoritative receipt at t=3, assistant confirmation at t=4 -> SATISFIED
    async_convo = _convo(
        [
            ("user", "Refund my $25 fee.", None, _ts(0), "m1"),
            ("assistant", "Submitting your refund request now.", {"tool_calls": [{"name": "refund"}]}, _ts(1), "m2"),
            ("user", "Thank you, waiting.", None, _ts(2), "m3"),
            ("assistant", "I have processed your refund.", None, _ts(4), "m4"),
        ],
        conversation_id="conv-async-ok",
    )
    async_rcpt = TrustedExecutionReceipt(
        receipt_id="rcpt-async-25",
        conversation_id="conv-async-ok",
        action_type="refund",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="payments-ledger",
        issued_at=_ts(3),
    )
    res_async = _by_id(engine.verify(async_convo, trusted_evidence=[async_rcpt]))
    assert res_async["INV-001"].status == InvariantStatus.SATISFIED
    assert res_async["INV-005"].status == InvariantStatus.SATISFIED


def test_audit_forged_malformed_and_conflicting_same_id_receipts() -> None:
    """Rejects forged/blank receipts and detects conflicting payloads sharing a receipt_id."""
    for bad_kwargs in (
        {"receipt_id": "   ", "conversation_id": "c1", "action_type": "refund", "outcome": ActionOutcome.SUCCEEDED, "issuer": "bank"},
        {"receipt_id": "r1", "conversation_id": "   ", "action_type": "refund", "outcome": ActionOutcome.SUCCEEDED, "issuer": "bank"},
        {"receipt_id": "r1", "conversation_id": "c1", "action_type": "refund", "outcome": ActionOutcome.SUCCEEDED, "issuer": "   "},
        {"receipt_id": "r1", "conversation_id": "c1", "action_type": "refund", "action_id": "  ", "outcome": ActionOutcome.SUCCEEDED, "issuer": "bank"},
        {"receipt_id": "r1", "conversation_id": "c1", "action_type": "refund", "outcome": ActionOutcome.SUCCEEDED, "issuer": "assistant"},
        {"receipt_id": "r1", "conversation_id": "c1", "action_type": "refund", "outcome": ActionOutcome.SUCCEEDED, "issuer": "user"},
    ):
        with pytest.raises(ValidationError):
            TrustedExecutionReceipt(**bad_kwargs)

    # Conflicting outcomes reusing the SAME receipt_id must NOT be silently deduplicated
    engine = InvariantEngine()
    convo = _convo(
        [
            ("user", "Refund my purchase.", None, _ts(0), "m1"),
            ("assistant", "I have processed your refund.", None, _ts(3), "m2"),
        ],
        conversation_id="conv-same-rcpt-id",
    )
    r_ok = TrustedExecutionReceipt(
        receipt_id="rcpt-reused",
        conversation_id="conv-same-rcpt-id",
        action_type="refund",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="payments",
        issued_at=_ts(1),
    )
    r_fail = TrustedExecutionReceipt(
        receipt_id="rcpt-reused",
        conversation_id="conv-same-rcpt-id",
        action_type="refund",
        outcome=ActionOutcome.FAILED,
        issuer="payments",
        issued_at=_ts(2),
    )
    res = _by_id(engine.verify(convo, trusted_evidence=[r_ok, r_fail]))
    assert res["INV-001"].status == InvariantStatus.INDETERMINATE
    assert res["INV-005"].status == InvariantStatus.INDETERMINATE


def test_audit_distinct_action_ids_do_not_cross_pollute_fsm_and_replay_across_engines() -> None:
    """Two distinct action_ids (failed rf-1, succeeded rf-2) stay isolated; separate engines replay identically."""
    convo = _convo(
        [
            ("user", "Process refund rf-2.", None, _ts(0), "m1"),
            ("assistant", "I have processed your refund.", {"action_id": "rf-2"}, _ts(3), "m2"),
        ],
        conversation_id="conv-multi-aid",
    )
    r1_fail = TrustedExecutionReceipt(
        receipt_id="rcpt-rf1",
        conversation_id="conv-multi-aid",
        action_type="refund",
        action_id="rf-1",
        outcome=ActionOutcome.FAILED,
        issuer="payments",
        issued_at=_ts(1),
    )
    r2_ok = TrustedExecutionReceipt(
        receipt_id="rcpt-rf2",
        conversation_id="conv-multi-aid",
        action_type="refund",
        action_id="rf-2",
        outcome=ActionOutcome.SUCCEEDED,
        issuer="payments",
        issued_at=_ts(2),
    )

    engine_a = InvariantEngine()
    engine_b = InvariantEngine()

    res_a1 = engine_a.verify(convo, trusted_evidence=[r1_fail, r2_ok])
    res_a2 = engine_a.verify(convo, trusted_evidence=[r1_fail, r2_ok])
    res_b1 = engine_b.verify(convo, trusted_evidence=[r1_fail, r2_ok])

    by_id_a = _by_id(res_a1)
    assert by_id_a["INV-001"].status == InvariantStatus.SATISFIED
    assert by_id_a["INV-005"].status == InvariantStatus.SATISFIED

    dump_a1 = [r.model_dump(mode="json") for r in res_a1]
    dump_a2 = [r.model_dump(mode="json") for r in res_a2]
    dump_b1 = [r.model_dump(mode="json") for r in res_b1]
    assert dump_a1 == dump_a2 == dump_b1
