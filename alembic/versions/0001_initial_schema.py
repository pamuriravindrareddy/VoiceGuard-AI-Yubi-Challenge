"""Initial Phase 2 baseline schema.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "conversations",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("external_id", sa.String(length=128), nullable=True),
        sa.Column("agent_id", sa.String(length=128), nullable=True),
        sa.Column("channel", sa.String(length=64), nullable=False),
        sa.Column("message_count", sa.Integer(), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_conversations_external_id", "conversations", ["external_id"])
    op.create_index("ix_conversations_agent_id", "conversations", ["agent_id"])
    op.create_index("ix_conversations_created_at", "conversations", ["created_at"])

    op.create_table(
        "messages",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "conversation_id",
            sa.String(length=64),
            sa.ForeignKey("conversations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("message_id", sa.String(length=128), nullable=False),
        sa.Column("turn_index", sa.Integer(), nullable=False),
        sa.Column("speaker", sa.String(length=32), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
    )
    op.create_index("ix_messages_conversation_id", "messages", ["conversation_id"])
    op.create_index("ix_messages_speaker", "messages", ["speaker"])
    op.create_index("ix_messages_conversation_turn", "messages", ["conversation_id", "turn_index"])
    op.create_index("ix_messages_conversation_msgid", "messages", ["conversation_id", "message_id"])

    op.create_table(
        "audit_reports",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "conversation_id",
            sa.String(length=64),
            sa.ForeignKey("conversations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_level", sa.String(length=32), nullable=False),
        sa.Column("total_violations", sa.Integer(), nullable=False),
        sa.Column("invariant_failures", sa.Integer(), nullable=False),
        sa.Column("ai_advisory_count", sa.Integer(), nullable=False),
        sa.Column("ai_provider", sa.String(length=64), nullable=False),
        sa.Column("processing_time_ms", sa.Float(), nullable=False),
        sa.Column("summary_json", sa.JSON(), nullable=False),
        sa.Column("audited_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("conversation_id", name="uq_audit_reports_conversation_id"),
    )
    op.create_index("ix_audit_reports_conversation_id", "audit_reports", ["conversation_id"])
    op.create_index("ix_audit_reports_risk_score", "audit_reports", ["risk_score"])
    op.create_index("ix_audit_reports_risk_level", "audit_reports", ["risk_level"])
    op.create_index("ix_audit_reports_audited_at", "audit_reports", ["audited_at"])
    op.create_index("ix_audit_reports_risk_audited", "audit_reports", ["risk_level", "audited_at"])

    op.create_table(
        "violations",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "audit_report_id",
            sa.String(length=64),
            sa.ForeignKey("audit_reports.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "conversation_id",
            sa.String(length=64),
            sa.ForeignKey("conversations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("message_id", sa.String(length=128), nullable=False),
        sa.Column("turn_index", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("rule_name", sa.String(length=256), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("is_deterministic", sa.Boolean(), nullable=False),
        sa.Column("evidence_json", sa.JSON(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("recommended_action", sa.String(length=64), nullable=False),
    )
    op.create_index("ix_violations_audit_report_id", "violations", ["audit_report_id"])
    op.create_index("ix_violations_conversation_id", "violations", ["conversation_id"])
    op.create_index("ix_violations_message_id", "violations", ["message_id"])
    op.create_index("ix_violations_rule_id", "violations", ["rule_id"])
    op.create_index("ix_violations_category", "violations", ["category"])
    op.create_index("ix_violations_severity", "violations", ["severity"])
    op.create_index("ix_violations_source", "violations", ["source"])
    op.create_index("ix_violations_severity_category", "violations", ["severity", "category"])
    op.create_index("ix_violations_deterministic", "violations", ["is_deterministic", "severity"])

    op.create_table(
        "invariant_results",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "audit_report_id",
            sa.String(length=64),
            sa.ForeignKey("audit_reports.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "conversation_id",
            sa.String(length=64),
            sa.ForeignKey("conversations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("invariant_id", sa.String(length=128), nullable=False),
        sa.Column("invariant_name", sa.String(length=256), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("violated_message_ids_json", sa.JSON(), nullable=False),
        sa.Column("evidence_json", sa.JSON(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("recommended_action", sa.String(length=64), nullable=False),
    )
    op.create_index("ix_invariant_results_audit_report_id", "invariant_results", ["audit_report_id"])
    op.create_index("ix_invariant_results_conversation_id", "invariant_results", ["conversation_id"])
    op.create_index("ix_invariant_results_invariant_id", "invariant_results", ["invariant_id"])
    op.create_index("ix_invariant_results_status", "invariant_results", ["status"])
    op.create_index("ix_invariant_results_severity", "invariant_results", ["severity"])
    op.create_index("ix_invariant_results_id_status", "invariant_results", ["invariant_id", "status"])


def downgrade() -> None:
    op.drop_table("invariant_results")
    op.drop_table("violations")
    op.drop_table("audit_reports")
    op.drop_table("messages")
    op.drop_table("conversations")
