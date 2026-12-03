"""Unit tests for SQLAlchemy ORM persistence and cascade behavior."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.models import (
    AuditReportRecord,
    ConversationRecord,
    InvariantResultRecord,
    MessageRecord,
    ViolationRecord,
)


def test_orm_models_persist_audit_graph_and_cascade_delete(db_session: Session) -> None:
    """Verify ORM models persist and cascade cleanly on SQLite and PostgreSQL-compatible types."""
    convo = ConversationRecord(
        id="conv-001",
        external_id="ext-999",
        agent_id="agent-alpha",
        channel="voice",
        message_count=1,
        metadata_json={"locale": "en-US"},
    )
    msg = MessageRecord(
        id="msg-pk-1",
        conversation_id="conv-001",
        message_id="msg-1",
        turn_index=0,
        speaker="assistant",
        content="Your balance is $500.",
        metadata_json={},
    )
    report = AuditReportRecord(
        id="rep-001",
        conversation_id="conv-001",
        risk_score=75.0,
        risk_level="high",
        total_violations=1,
        invariant_failures=1,
        ai_advisory_count=0,
        ai_provider="disabled",
        processing_time_ms=2.4,
        summary_json={"deterministic_only": True},
    )
    violation = ViolationRecord(
        id="viol-pk-1",
        audit_report_id="rep-001",
        conversation_id="conv-001",
        message_id="msg-1",
        turn_index=0,
        rule_id="POL-PRIV-001",
        rule_name="Unverified Account Disclosure",
        category="privacy_leak",
        severity="high",
        confidence=0.95,
        source="deterministic_privacy",
        is_deterministic=True,
        evidence_json={"matched_text": "Your balance is $500."},
        explanation="Disclosed balance before caller verification.",
        recommended_action="escalate",
    )
    invariant = InvariantResultRecord(
        id="inv-pk-1",
        audit_report_id="rep-001",
        conversation_id="conv-001",
        invariant_id="INV-001",
        invariant_name="No PII Without Verification",
        status="violated",
        severity="high",
        confidence=1.0,
        violated_message_ids_json=["msg-1"],
        evidence_json=[{"matched_text": "Your balance is $500."}],
        explanation="Caller identity was not verified prior to disclosure.",
        recommended_action="escalate",
    )

    db_session.add_all([convo, msg, report, violation, invariant])
    db_session.commit()

    fetched = db_session.scalar(select(ConversationRecord).where(ConversationRecord.id == "conv-001"))
    assert fetched is not None
    assert len(fetched.messages) == 1
    assert fetched.audit_report is not None
    assert len(fetched.audit_report.violations) == 1
    assert len(fetched.audit_report.invariant_results) == 1

    # Cascade deletion removes child audit records when conversation is deleted
    db_session.delete(fetched)
    db_session.commit()

    assert db_session.scalar(select(AuditReportRecord).where(AuditReportRecord.id == "rep-001")) is None
    assert db_session.scalar(select(ViolationRecord).where(ViolationRecord.id == "viol-pk-1")) is None
    assert db_session.scalar(select(InvariantResultRecord).where(InvariantResultRecord.id == "inv-pk-1")) is None
