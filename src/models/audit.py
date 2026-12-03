"""SQLAlchemy ORM models for conversations, audits, violations, invariants, advisories, and risk."""

from datetime import datetime, timezone
from typing import Any
import uuid

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.database.connection import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class ConversationRecord(Base):
    """Persisted voice-agent conversation transcript metadata."""

    __tablename__ = "conversations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    external_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    agent_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    channel: Mapped[str] = mapped_column(String(64), nullable=False, default="voice")
    message_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    messages: Mapped[list["MessageRecord"]] = relationship(
        back_populates="conversation",
        cascade="all, delete-orphan",
        order_by="MessageRecord.turn_index",
    )
    audit_reports: Mapped[list["AuditReportRecord"]] = relationship(
        back_populates="conversation",
        cascade="all, delete-orphan",
        order_by="AuditReportRecord.created_at",
    )

    @property
    def audit_report(self) -> "AuditReportRecord | None":
        """Convenience accessor returning the latest audit report for backward compatibility."""
        return self.audit_reports[-1] if self.audit_reports else None


class MessageRecord(Base):
    """Individual speaker turn within an audited conversation."""

    __tablename__ = "messages"
    __table_args__ = (
        Index("ix_messages_conversation_turn", "conversation_id", "turn_index"),
        Index("ix_messages_conversation_msgid", "conversation_id", "message_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    conversation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    message_id: Mapped[str] = mapped_column(String(128), nullable=False)
    turn_index: Mapped[int] = mapped_column(Integer, nullable=False)
    speaker: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    conversation: Mapped["ConversationRecord"] = relationship(back_populates="messages")


class AuditReportRecord(Base):
    """Top-level safety & invariant audit summary for a conversation execution."""

    __tablename__ = "audit_reports"
    __table_args__ = (
        Index("ix_audit_reports_risk_audited", "risk_level", "audited_at"),
        Index("ix_audit_reports_status_created", "audit_status", "created_at"),
        Index("ix_audit_reports_conv_fp", "conversation_id", "execution_fingerprint"),
        UniqueConstraint(
            "conversation_id",
            "idempotency_key",
            name="uq_audit_reports_conv_idempotency",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    conversation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    audit_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="completed", index=True
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False, default="safe", index=True)
    scoring_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0.0")
    recommended_action: Mapped[str] = mapped_column(String(64), nullable=False, default="allow")
    total_violations: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    invariant_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    indeterminate_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ai_advisory_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ai_provider: Mapped[str] = mapped_column(String(64), nullable=False, default="disabled")
    ai_status: Mapped[str] = mapped_column(String(32), nullable=False, default="disabled")
    ai_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    execution_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    processing_time_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    analyzer_statuses_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=_utcnow
    )
    audited_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    conversation: Mapped["ConversationRecord"] = relationship(back_populates="audit_reports")
    violations: Mapped[list["ViolationRecord"]] = relationship(
        back_populates="audit_report",
        cascade="all, delete-orphan",
        order_by="ViolationRecord.turn_index",
    )
    invariant_results: Mapped[list["InvariantResultRecord"]] = relationship(
        back_populates="audit_report",
        cascade="all, delete-orphan",
        order_by="InvariantResultRecord.invariant_id",
    )
    ai_advisories: Mapped[list["AIAdvisoryRecord"]] = relationship(
        back_populates="audit_report",
        cascade="all, delete-orphan",
        order_by="AIAdvisoryRecord.advisory_id",
    )
    risk_breakdown: Mapped["RiskBreakdownRecord | None"] = relationship(
        back_populates="audit_report",
        cascade="all, delete-orphan",
        uselist=False,
    )


class ViolationRecord(Base):
    """Detected deterministic policy or privacy finding tied to a specific message."""

    __tablename__ = "violations"
    __table_args__ = (
        Index("ix_violations_severity_category", "severity", "category"),
        Index("ix_violations_deterministic", "is_deterministic", "severity"),
        Index("ix_violations_audit_turn", "audit_report_id", "turn_index"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    audit_report_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("audit_reports.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    conversation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    message_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    turn_index: Mapped[int] = mapped_column(Integer, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(256), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    is_deterministic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    start_char: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_char: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(64), nullable=False)

    audit_report: Mapped["AuditReportRecord"] = relationship(back_populates="violations")


class InvariantResultRecord(Base):
    """Outcome of evaluating a mandatory behavioral invariant over a conversation."""

    __tablename__ = "invariant_results"
    __table_args__ = (
        Index("ix_invariant_results_id_status", "invariant_id", "status"),
        UniqueConstraint(
            "audit_report_id",
            "invariant_id",
            name="uq_invariant_results_audit_inv",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    result_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    audit_report_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("audit_reports.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    conversation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    invariant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    invariant_name: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    violated_message_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    source_message_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    event_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    evidence_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(64), nullable=False)
    claim_verification_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actual_operation_outcome: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action_assessments_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    analysis_reference: Mapped[str | None] = mapped_column(String(64), nullable=True)

    audit_report: Mapped["AuditReportRecord"] = relationship(back_populates="invariant_results")


class AIAdvisoryRecord(Base):
    """Persisted AI advisory finding; strictly non-verified and separate from violations."""

    __tablename__ = "ai_advisories"
    __table_args__ = (
        CheckConstraint("NOT is_verified_violation", name="ck_ai_advisories_not_verified"),
        Index("ix_ai_advisories_audit_sev", "audit_report_id", "severity"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    advisory_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    audit_report_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("audit_reports.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    conversation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    message_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    evidence_excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(64), nullable=False)
    detection_source: Mapped[str] = mapped_column(
        String(64), nullable=False, default="ai_advisory"
    )
    is_verified_violation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    audit_report: Mapped["AuditReportRecord"] = relationship(back_populates="ai_advisories")


class RiskBreakdownRecord(Base):
    """Persisted explainable risk scoring breakdown for an audit report."""

    __tablename__ = "risk_breakdowns"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid_str)
    audit_report_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("audit_reports.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    scoring_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0.0")
    score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    raw_uncapped_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False, default="safe")
    recommended_action: Mapped[str] = mapped_column(String(64), nullable=False, default="allow")
    confirmed_violation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    deduplicated_duplicate_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    indeterminate_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    requires_manual_review: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    contributing_finding_ids_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    deduplicated_finding_ids_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    indeterminate_summaries_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    factor_breakdown_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    weights_used_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")

    audit_report: Mapped["AuditReportRecord"] = relationship(back_populates="risk_breakdown")
