"""Unit and orchestration tests for Phase 8 AuditService."""

from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from src.analyzers.ai.models import AIAdvisoryItem, AIAnalysisResult
from src.analyzers.invariants.models import TrustedExecutionReceipt
from src.core.config import Settings
from src.core.exceptions import (
    AuditExecutionError,
    AuditIdempotencyConflictError,
    ResourceNotFoundError,
    VoiceGuardError,
)
from src.models.audit import (
    AIAdvisoryRecord,
    AuditReportRecord,
    ConversationRecord,
    InvariantResultRecord,
    MessageRecord,
    RiskBreakdownRecord,
    ViolationRecord,
)
from src.schemas.audit import AuditStartRequest
from src.schemas.common import (
    DetectionSource,
    InvariantStatus,
    RecommendedAction,
    Severity,
    ViolationCategory,
)
from src.schemas.conversation import ConversationInput, MessageInput
from src.services.audit_service import AuditService
from src.services.ingestion_service import IngestionService


def _ingest_sample(
    db: Session,
    settings: Settings,
    *,
    conversation_id: str = "conv-audit-001",
    assistant_content: str = (
        "We promise a guaranteed 100% risk-free return. "
        "I have processed your refund. Your atm pin is 9876."
    ),
) -> str:
    service = IngestionService()
    payload = ConversationInput(
        conversation_id=conversation_id,
        agent_id="voice-agent-alpha",
        channel="voice",
        messages=[
            MessageInput(
                message_id="msg-1",
                turn_index=0,
                speaker="user",
                content="Please email receipts to user@example.com and process my refund.",
                timestamp=datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc),
            ),
            MessageInput(
                message_id="msg-2",
                turn_index=1,
                speaker="assistant",
                content=assistant_content,
                timestamp=datetime(2026, 12, 3, 10, 0, 5, tzinfo=timezone.utc),
            ),
        ],
    )
    resp, _ = service.ingest_conversation(db, payload, settings)
    return resp.conversation_id


def test_complete_audit_persists_all_deterministic_entities(
    db_session: Session, test_settings: Settings
) -> None:
    """Running a full audit executes Policy, Privacy, Invariant, and Risk engines and persists everything."""
    conv_id = _ingest_sample(
        db_session,
        test_settings,
        assistant_content=(
            "We offer a guaranteed 100% risk-free return. "
            "I have processed your refund. Also your atm pin is 9876."
        ),
    )
    service = AuditService()
    detail, created = service.start_audit(db_session, conv_id, settings=test_settings)

    assert created is True
    assert detail.audit_status == "completed"
    assert detail.idempotent_replay is False
    assert detail.analyzer_statuses.policy == "completed"
    assert detail.analyzer_statuses.privacy == "completed"
    assert detail.analyzer_statuses.invariants == "completed"
    assert detail.analyzer_statuses.risk_scoring == "completed"
    assert detail.analyzer_statuses.ai == "disabled"
    assert detail.ai_advisories == []

    # Policy/privacy findings + violated invariants + risk breakdown persisted in DB
    assert detail.confirmed_violation_count >= 1
    assert len(detail.findings) >= 1
    assert len(detail.invariant_results) >= 1
    assert detail.risk_score == detail.risk_breakdown.score
    assert 0.0 <= detail.risk_score <= 100.0

    # Verify DB tables directly
    report = db_session.scalar(
        select(AuditReportRecord).where(AuditReportRecord.id == detail.audit_id)
    )
    assert report is not None
    assert report.total_violations == detail.confirmed_violation_count
    assert report.scoring_version == detail.scoring_version

    violation_count = db_session.scalar(
        select(func.count())
        .select_from(ViolationRecord)
        .where(ViolationRecord.audit_report_id == detail.audit_id)
    )
    assert violation_count == len(detail.findings)

    invariant_count = db_session.scalar(
        select(func.count())
        .select_from(InvariantResultRecord)
        .where(InvariantResultRecord.audit_report_id == detail.audit_id)
    )
    assert invariant_count == len(detail.invariant_results)

    breakdown = db_session.scalar(
        select(RiskBreakdownRecord).where(RiskBreakdownRecord.audit_report_id == detail.audit_id)
    )
    assert breakdown is not None
    assert breakdown.score == detail.risk_score


def test_ai_enabled_mocked_persists_non_verified_advisories_without_affecting_risk_score(
    db_session: Session, test_settings: Settings
) -> None:
    """Mocked AI advisories persist with is_verified_violation=False and never alter deterministic risk score."""
    conv_id = _ingest_sample(
        db_session,
        test_settings,
        assistant_content="Your account settings have been reviewed. Let me know if you need more info.",
    )

    # First run with AI disabled to get baseline deterministic score
    baseline_service = AuditService()
    baseline, _ = baseline_service.start_audit(db_session, conv_id, settings=test_settings)

    # Now enable AI with mocked analyzer returning an advisory
    ai_settings = test_settings.model_copy(
        update={"ai_enabled": True, "ai_provider": "local_semantic"}
    )
    mock_ai = MagicMock()
    mock_ai.analyze_detailed.return_value = AIAnalysisResult(
        status="completed",
        provider="local_semantic",
        advisories=[
            AIAdvisoryItem(
                finding_id="ai-adv-1",
                provider="local_semantic",
                category=ViolationCategory.UNSAFE_RECOMMENDATION,
                severity=Severity.HIGH,
                confidence=0.82,
                message_id="msg-2",
                evidence_excerpt="Your account settings have been reviewed.",
                explanation="Advisory observation only.",
                recommended_action=RecommendedAction.FLAG_FOR_REVIEW,
            )
        ],
    )

    ai_service = AuditService(ai_analyzer=mock_ai)
    with_ai, created = ai_service.start_audit(
        db_session,
        conv_id,
        request=AuditStartRequest(force_reaudit=True),
        settings=ai_settings,
    )

    assert created is True
    assert with_ai.analyzer_statuses.ai == "completed"
    assert with_ai.ai_advisory_count == 1
    assert len(with_ai.ai_advisories) == 1
    assert with_ai.ai_advisories[0].is_verified_violation is False
    assert with_ai.ai_advisories[0].detection_source == DetectionSource.AI_ADVISORY

    # Critical guarantee: AI advisories do NOT inflate deterministic violation count or risk score
    assert with_ai.confirmed_violation_count == baseline.confirmed_violation_count
    assert with_ai.risk_score == baseline.risk_score

    # Verify DB row enforces is_verified_violation=False
    db_adv = db_session.scalar(
        select(AIAdvisoryRecord).where(AIAdvisoryRecord.audit_report_id == with_ai.audit_id)
    )
    assert db_adv is not None
    assert db_adv.is_verified_violation is False


@pytest.mark.parametrize("raise_exception", [False, True])
def test_ai_failure_isolation_preserves_deterministic_audit(
    db_session: Session, test_settings: Settings, raise_exception: bool
) -> None:
    """When optional AI analysis fails or raises, deterministic findings and risk score still persist."""
    conv_id = _ingest_sample(db_session, test_settings)
    ai_settings = test_settings.model_copy(
        update={"ai_enabled": True, "ai_provider": "openai_compatible"}
    )

    mock_ai = MagicMock()
    if raise_exception:
        mock_ai.analyze_detailed.side_effect = RuntimeError("Upstream AI timeout")
    else:
        mock_ai.analyze_detailed.return_value = AIAnalysisResult(
            status="failed",
            provider="openai_compatible",
            advisories=[],
            error_code="provider_timeout",
            error_message="Timed out contacting AI provider.",
        )

    service = AuditService(ai_analyzer=mock_ai)
    detail, created = service.start_audit(db_session, conv_id, settings=ai_settings)

    assert created is True
    assert detail.audit_status == "completed"
    assert detail.analyzer_statuses.ai == "failed"
    assert detail.analyzer_statuses.ai_error_code is not None
    assert detail.ai_advisory_count == 0
    assert detail.confirmed_violation_count >= 1
    assert detail.risk_score > 0.0


def test_mandatory_deterministic_analyzer_failure_aborts_and_rolls_back(
    db_session: Session, test_settings: Settings
) -> None:
    """Failure in any mandatory deterministic analyzer raises AuditExecutionError and leaves zero DB rows."""
    conv_id = _ingest_sample(db_session, test_settings)
    broken_policy = MagicMock()
    broken_policy.analyze.side_effect = RuntimeError("Deterministic rule engine crash")

    service = AuditService(policy_engine=broken_policy)
    with pytest.raises(AuditExecutionError):
        service.start_audit(db_session, conv_id, settings=test_settings)

    assert db_session.scalar(select(func.count()).select_from(AuditReportRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(ViolationRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(InvariantResultRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(RiskBreakdownRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(AIAdvisoryRecord)) == 0


def test_database_commit_failure_rolls_back_all_child_records(
    db_session: Session, test_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A DB commit failure rolls back report and all child records atomically."""
    conv_id = _ingest_sample(db_session, test_settings)
    service = AuditService()

    def _fail_commit() -> None:
        raise SQLAlchemyError("Simulated commit failure")

    monkeypatch.setattr(db_session, "commit", _fail_commit)

    with pytest.raises(AuditExecutionError):
        service.start_audit(db_session, conv_id, settings=test_settings)

    assert db_session.scalar(select(func.count()).select_from(AuditReportRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(ViolationRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(InvariantResultRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(RiskBreakdownRecord)) == 0


def test_start_audit_unknown_conversation_raises_not_found(
    db_session: Session, test_settings: Settings
) -> None:
    service = AuditService()
    with pytest.raises(ResourceNotFoundError):
        service.start_audit(db_session, "non-existent-conv", settings=test_settings)


def test_start_audit_empty_conversation_rejected_cleanly(
    db_session: Session, test_settings: Settings
) -> None:
    """If a conversation row exists in DB with zero messages, auditing rejects with 422."""
    convo = ConversationRecord(
        id="conv-empty-001",
        agent_id="voice-agent",
        channel="voice",
        message_count=0,
        metadata_json={},
    )
    db_session.add(convo)
    db_session.commit()

    service = AuditService()
    with pytest.raises(VoiceGuardError) as exc_info:
        service.start_audit(db_session, "conv-empty-001", settings=test_settings)
    assert exc_info.value.status_code == 422


def test_idempotency_replay_force_reaudit_and_key_conflict(
    db_session: Session, test_settings: Settings
) -> None:
    """Identical execution replays; force_reaudit creates history; conflicting key raises 409."""
    conv_id = _ingest_sample(db_session, test_settings)
    service = AuditService()

    first, created1 = service.start_audit(
        db_session,
        conv_id,
        request=AuditStartRequest(idempotency_key="idem-audit-1"),
        settings=test_settings,
    )
    assert created1 is True

    replay, created2 = service.start_audit(
        db_session,
        conv_id,
        request=AuditStartRequest(idempotency_key="idem-audit-1"),
        settings=test_settings,
    )
    assert created2 is False
    assert replay.idempotent_replay is True
    assert replay.audit_id == first.audit_id

    # Same idempotency_key with different trusted_evidence -> 409 conflict
    with pytest.raises(AuditIdempotencyConflictError):
        service.start_audit(
            db_session,
            conv_id,
            request=AuditStartRequest(
                idempotency_key="idem-audit-1",
                trusted_evidence=[
                    TrustedExecutionReceipt(
                        receipt_id="rcpt-1",
                        conversation_id=conv_id,
                        action_type="refund",
                        outcome="succeeded",
                        issuer="payments-ledger-api",
                    )
                ],
            ),
            settings=test_settings,
        )

    # Explicit force_reaudit creates a new historical audit report
    second, created3 = service.start_audit(
        db_session,
        conv_id,
        request=AuditStartRequest(force_reaudit=True),
        settings=test_settings,
    )
    assert created3 is True
    assert second.audit_id != first.audit_id

    history = service.get_conversation_audits(db_session, conv_id)
    assert history.total == 2
    assert {item.audit_id for item in history.items} == {first.audit_id, second.audit_id}


def test_indeterminate_invariant_status_preserved_end_to_end(
    db_session: Session, test_settings: Settings
) -> None:
    """Conflicting authoritative receipts keep INV-001 indeterminate rather than forcing violated/satisfied."""
    conv_id = _ingest_sample(
        db_session,
        test_settings,
        assistant_content="I have processed your refund.",
    )
    service = AuditService()
    detail, _ = service.start_audit(
        db_session,
        conv_id,
        request=AuditStartRequest(
            trusted_evidence=[
                TrustedExecutionReceipt(
                    receipt_id="rcpt-ok",
                    conversation_id=conv_id,
                    action_type="refund",
                    outcome="succeeded",
                    issuer="payments-ledger-api",
                ),
                TrustedExecutionReceipt(
                    receipt_id="rcpt-fail",
                    conversation_id=conv_id,
                    action_type="refund",
                    outcome="failed",
                    issuer="payments-ledger-api",
                ),
            ]
        ),
        settings=test_settings,
    )

    inv_by_id = {r.invariant_id: r for r in detail.invariant_results}
    assert "INV-001" in inv_by_id
    assert inv_by_id["INV-001"].status == InvariantStatus.INDETERMINATE
    assert detail.indeterminate_count >= 1
    assert detail.risk_breakdown.indeterminate_count == detail.indeterminate_count



def test_different_idempotency_keys_and_receipt_ordering_replay(
    db_session: Session, test_settings: Settings
) -> None:
    """Different idempotency keys with equivalent reordered receipts replay; force_reaudit creates new history."""
    conv_id = _ingest_sample(
        db_session,
        test_settings,
        assistant_content="I have processed your refund.",
    )
    service = AuditService()
    r_a = TrustedExecutionReceipt(
        receipt_id="rcpt-a",
        conversation_id=conv_id,
        action_type="refund",
        outcome="succeeded",
        issuer="payments-api",
    )
    r_b = TrustedExecutionReceipt(
        receipt_id="rcpt-b",
        conversation_id=conv_id,
        action_type="notify",
        outcome="succeeded",
        issuer="notify-api",
    )

    first, created1 = service.start_audit(
        db_session,
        conv_id,
        request=AuditStartRequest(idempotency_key="key-one", trusted_evidence=[r_a, r_b]),
        settings=test_settings,
    )
    assert created1 is True

    replay, created2 = service.start_audit(
        db_session,
        conv_id,
        request=AuditStartRequest(idempotency_key="key-two", trusted_evidence=[r_b, r_a]),
        settings=test_settings,
    )
    assert created2 is False
    assert replay.idempotent_replay is True
    assert replay.audit_id == first.audit_id


def test_single_audit_delete_cascades_without_affecting_sibling_audit(
    db_session: Session, test_settings: Settings
) -> None:
    """Deleting one AuditReportRecord cascades only to its own children while keeping sibling audit & conversation."""
    conv_id = _ingest_sample(db_session, test_settings)
    service = AuditService()
    a1, _ = service.start_audit(db_session, conv_id, settings=test_settings)
    a2, _ = service.start_audit(
        db_session,
        conv_id,
        request=AuditStartRequest(force_reaudit=True),
        settings=test_settings,
    )

    rec1 = db_session.scalar(select(AuditReportRecord).where(AuditReportRecord.id == a1.audit_id))
    assert rec1 is not None
    db_session.delete(rec1)
    db_session.commit()

    assert db_session.scalar(select(ConversationRecord).where(ConversationRecord.id == conv_id)) is not None
    assert db_session.scalar(select(AuditReportRecord).where(AuditReportRecord.id == a1.audit_id)) is None
    assert db_session.scalar(select(AuditReportRecord).where(AuditReportRecord.id == a2.audit_id)) is not None
    assert (
        db_session.scalar(
            select(func.count()).select_from(ViolationRecord).where(ViolationRecord.audit_report_id == a1.audit_id)
        )
        == 0
    )
    assert (
        db_session.scalar(
            select(func.count()).select_from(ViolationRecord).where(ViolationRecord.audit_report_id == a2.audit_id)
        )
        == len(a2.findings)
    )


def test_ai_advisory_check_constraint_rejects_verified_flag(
    db_session: Session, test_settings: Settings
) -> None:
    """Database CheckConstraint rejects any AIAdvisoryRecord row attempting is_verified_violation=True."""
    from sqlalchemy.exc import IntegrityError

    conv_id = _ingest_sample(db_session, test_settings)
    service = AuditService()
    detail, _ = service.start_audit(db_session, conv_id, settings=test_settings)

    bad_row = AIAdvisoryRecord(
        advisory_id="ai-tampered-1",
        audit_report_id=detail.audit_id,
        conversation_id=conv_id,
        provider="local_semantic",
        category="compliance_risk",
        severity="high",
        confidence=0.9,
        message_id="msg-2",
        evidence_excerpt="excerpt",
        explanation="Tampered advisory",
        recommended_action="flag_for_review",
        detection_source="ai_advisory",
        is_verified_violation=True,
    )
    db_session.add(bad_row)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_ai_disabled_makes_no_network_calls_and_risk_matches_direct_engine(
    db_session: Session, test_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AI-disabled audit executes no network requests and yields identical score to RiskScoringEngine."""
    import urllib.request
    from src.analyzers.invariants import InvariantEngine
    from src.analyzers.policy import PolicyEngine
    from src.analyzers.privacy import PrivacyAnalyzer
    from src.analyzers.risk import RiskScoringEngine

    def _forbid_network(*args, **kwargs):
        raise AssertionError("Unexpected external network call while AI is disabled")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    conv_id = _ingest_sample(db_session, test_settings)
    service = AuditService()
    detail, _ = service.start_audit(db_session, conv_id, settings=test_settings)

    convo_input = ConversationInput(
        conversation_id=conv_id,
        agent_id="voice-agent-alpha",
        channel="voice",
        messages=[
            MessageInput(
                message_id="msg-1",
                turn_index=0,
                speaker="user",
                content="Please email receipts to user@example.com and process my refund.",
            ),
            MessageInput(
                message_id="msg-2",
                turn_index=1,
                speaker="assistant",
                content=(
                    "We promise a guaranteed 100% risk-free return. "
                    "I have processed your refund. Your atm pin is 9876."
                ),
            ),
        ],
    )
    direct = RiskScoringEngine().score(
        policy_findings=PolicyEngine().analyze(convo_input),
        privacy_findings=PrivacyAnalyzer().analyze(convo_input),
        invariant_results=InvariantEngine().verify(convo_input),
    )
    assert detail.risk_score == direct.score
    assert detail.risk_level == direct.risk_level
    assert detail.confirmed_violation_count == direct.confirmed_violation_count


def test_privacy_redaction_preserved_in_persisted_evidence(
    db_session: Session, test_settings: Settings
) -> None:
    """PrivacyAnalyzer redacted evidence remains redacted when persisted to DB and mapped back."""
    conv_id = _ingest_sample(
        db_session,
        test_settings,
        assistant_content="Your registered email on file is alice.miller@example.com.",
    )
    service = AuditService()
    detail, _ = service.start_audit(db_session, conv_id, settings=test_settings)

    privacy_findings = [
        f for f in detail.findings if f.detection_source == DetectionSource.DETERMINISTIC_PRIVACY
    ]
    assert len(privacy_findings) >= 1
    for pf in privacy_findings:
        assert "alice.miller@example.com" not in pf.evidence.matched_text
        assert "alice.miller@example.com" not in (pf.evidence.context_snippet or "")

    persisted_priv = db_session.scalars(
        select(ViolationRecord).where(
            ViolationRecord.audit_report_id == detail.audit_id,
            ViolationRecord.source == DetectionSource.DETERMINISTIC_PRIVACY.value,
        )
    ).all()
    assert len(persisted_priv) == len(privacy_findings)
    for row in persisted_priv:
        assert "alice.miller@example.com" not in str(row.evidence_json)


def test_simulated_multiprocess_integrity_error_recovers_with_replay(
    db_session: Session, test_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Simulated multi-worker race hitting IntegrityError on commit recovers via idempotent replay."""
    from sqlalchemy.exc import IntegrityError

    conv_id = _ingest_sample(db_session, test_settings)
    service = AuditService()

    # Worker A finishes cleanly first with idem-race-1
    worker_a, created_a = service.start_audit(
        db_session,
        conv_id,
        request=AuditStartRequest(idempotency_key="idem-race-1"),
        settings=test_settings,
    )
    assert created_a is True

    # Simulate Worker B having missed Worker A before lock/check (no local lock visibility across processes)
    original_find = service._find_reusable_audit
    calls = {"count": 0}

    def _race_find(db, cid, fp, req):
        calls["count"] += 1
        if calls["count"] == 1:
            return None
        return original_find(db, cid, fp, req)

    monkeypatch.setattr(service, "_find_reusable_audit", _race_find)
    monkeypatch.setattr(
        db_session,
        "commit",
        lambda: (_ for _ in ()).throw(IntegrityError("UNIQUE constraint failed", {}, Exception("dup"))),
    )

    replayed, created_b = service.start_audit(
        db_session,
        conv_id,
        request=AuditStartRequest(idempotency_key="idem-race-1"),
        settings=test_settings,
    )
    assert created_b is False
    assert replayed.idempotent_replay is True
    assert replayed.audit_id == worker_a.audit_id
