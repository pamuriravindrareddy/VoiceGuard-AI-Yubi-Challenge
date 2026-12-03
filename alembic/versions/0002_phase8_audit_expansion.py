"""Phase 8 audit orchestration, AI advisories, risk breakdowns, and multi-audit history.

Revision ID: 0002_phase8_audit_expansion
Revises: 0001_initial_schema
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_phase8_audit_expansion"
down_revision: Union[str, Sequence[str], None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    is_sqlite = bind.dialect.name == "sqlite"

    # Drop any existing single-audit-per-conversation unique constraint/index cleanly
    existing_uqs = inspector.get_unique_constraints("audit_reports")
    existing_ixs = inspector.get_indexes("audit_reports")

    recreate_mode = "always" if is_sqlite else "auto"
    with op.batch_alter_table("audit_reports", recreate=recreate_mode) as batch_op:
        for uq in existing_uqs:
            if uq.get("column_names") == ["conversation_id"] and uq.get("name"):
                batch_op.drop_constraint(uq["name"], type_="unique")
        for ix in existing_ixs:
            if ix.get("unique") and ix.get("column_names") == ["conversation_id"] and ix.get("name"):
                batch_op.drop_index(ix["name"])
                batch_op.create_index(ix["name"], ["conversation_id"])

        batch_op.add_column(
            sa.Column("audit_status", sa.String(length=32), nullable=False, server_default="completed")
        )
        batch_op.add_column(
            sa.Column("scoring_version", sa.String(length=32), nullable=False, server_default="1.0.0")
        )
        batch_op.add_column(
            sa.Column("recommended_action", sa.String(length=64), nullable=False, server_default="allow")
        )
        batch_op.add_column(
            sa.Column("indeterminate_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("ai_status", sa.String(length=32), nullable=False, server_default="disabled")
        )
        batch_op.add_column(sa.Column("ai_error_code", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("idempotency_key", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("execution_fingerprint", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column("analyzer_statuses_json", sa.JSON(), nullable=False, server_default="{}")
        )
        batch_op.add_column(sa.Column("created_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_unique_constraint(
            "uq_audit_reports_conv_idempotency",
            ["conversation_id", "idempotency_key"],
        )
        batch_op.create_index("ix_audit_reports_audit_status", ["audit_status"])
        batch_op.create_index("ix_audit_reports_execution_fingerprint", ["execution_fingerprint"])
        batch_op.create_index("ix_audit_reports_created_at", ["created_at"])
        batch_op.create_index("ix_audit_reports_status_created", ["audit_status", "created_at"])
        batch_op.create_index("ix_audit_reports_conv_fp", ["conversation_id", "execution_fingerprint"])

    # Backfill created_at / completed_at from audited_at for existing rows
    op.execute(
        sa.text(
            "UPDATE audit_reports SET created_at = audited_at, completed_at = audited_at "
            "WHERE created_at IS NULL"
        )
    )
    with op.batch_alter_table("audit_reports") as batch_op:
        batch_op.alter_column("created_at", existing_type=sa.DateTime(timezone=True), nullable=False)

    with op.batch_alter_table("violations") as batch_op:
        batch_op.add_column(
            sa.Column("finding_id", sa.String(length=64), nullable=False, server_default="")
        )
        batch_op.add_column(sa.Column("start_char", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("end_char", sa.Integer(), nullable=True))
        batch_op.create_index("ix_violations_finding_id", ["finding_id"])
        batch_op.create_index("ix_violations_audit_turn", ["audit_report_id", "turn_index"])

    with op.batch_alter_table("invariant_results") as batch_op:
        batch_op.add_column(sa.Column("result_id", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column("source_message_ids_json", sa.JSON(), nullable=False, server_default="[]")
        )
        batch_op.add_column(
            sa.Column("event_ids_json", sa.JSON(), nullable=False, server_default="[]")
        )
        batch_op.add_column(sa.Column("claim_verification_status", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("actual_operation_outcome", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column("action_assessments_json", sa.JSON(), nullable=False, server_default="[]")
        )
        batch_op.add_column(sa.Column("analysis_reference", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_invariant_results_result_id", ["result_id"])
        batch_op.create_unique_constraint(
            "uq_invariant_results_audit_inv",
            ["audit_report_id", "invariant_id"],
        )

    op.create_table(
        "ai_advisories",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("advisory_id", sa.String(length=64), nullable=False),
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
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("message_id", sa.String(length=128), nullable=False),
        sa.Column("evidence_excerpt", sa.Text(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("recommended_action", sa.String(length=64), nullable=False),
        sa.Column("detection_source", sa.String(length=64), nullable=False),
        sa.Column("is_verified_violation", sa.Boolean(), nullable=False),
        sa.CheckConstraint("NOT is_verified_violation", name="ck_ai_advisories_not_verified"),
    )
    op.create_index("ix_ai_advisories_advisory_id", "ai_advisories", ["advisory_id"])
    op.create_index("ix_ai_advisories_audit_report_id", "ai_advisories", ["audit_report_id"])
    op.create_index("ix_ai_advisories_conversation_id", "ai_advisories", ["conversation_id"])
    op.create_index("ix_ai_advisories_category", "ai_advisories", ["category"])
    op.create_index("ix_ai_advisories_severity", "ai_advisories", ["severity"])
    op.create_index("ix_ai_advisories_message_id", "ai_advisories", ["message_id"])
    op.create_index("ix_ai_advisories_audit_sev", "ai_advisories", ["audit_report_id", "severity"])

    op.create_table(
        "risk_breakdowns",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "audit_report_id",
            sa.String(length=64),
            sa.ForeignKey("audit_reports.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column("scoring_version", sa.String(length=32), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("raw_uncapped_score", sa.Float(), nullable=False),
        sa.Column("risk_level", sa.String(length=32), nullable=False),
        sa.Column("recommended_action", sa.String(length=64), nullable=False),
        sa.Column("confirmed_violation_count", sa.Integer(), nullable=False),
        sa.Column("deduplicated_duplicate_count", sa.Integer(), nullable=False),
        sa.Column("indeterminate_count", sa.Integer(), nullable=False),
        sa.Column("requires_manual_review", sa.Boolean(), nullable=False),
        sa.Column("contributing_finding_ids_json", sa.JSON(), nullable=False),
        sa.Column("deduplicated_finding_ids_json", sa.JSON(), nullable=False),
        sa.Column("indeterminate_summaries_json", sa.JSON(), nullable=False),
        sa.Column("factor_breakdown_json", sa.JSON(), nullable=False),
        sa.Column("weights_used_json", sa.JSON(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
    )
    op.create_index("ix_risk_breakdowns_audit_report_id", "risk_breakdowns", ["audit_report_id"], unique=True)


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    duplicate_conv = bind.execute(
        sa.text(
            "SELECT conversation_id FROM audit_reports "
            "GROUP BY conversation_id HAVING COUNT(*) > 1 LIMIT 1"
        )
    ).first()
    if duplicate_conv is not None:
        raise RuntimeError(
            "Cannot downgrade to 0001_initial_schema while conversations have multiple historical "
            "audit_reports rows. Archive or prune extra audit_reports before downgrading."
        )

    op.drop_table("risk_breakdowns")
    op.drop_table("ai_advisories")

    recreate_mode = "always" if is_sqlite else "auto"
    with op.batch_alter_table("invariant_results", recreate=recreate_mode) as batch_op:
        batch_op.drop_constraint("uq_invariant_results_audit_inv", type_="unique")
        batch_op.drop_index("ix_invariant_results_result_id")
        batch_op.drop_column("analysis_reference")
        batch_op.drop_column("action_assessments_json")
        batch_op.drop_column("actual_operation_outcome")
        batch_op.drop_column("claim_verification_status")
        batch_op.drop_column("event_ids_json")
        batch_op.drop_column("source_message_ids_json")
        batch_op.drop_column("result_id")

    with op.batch_alter_table("violations", recreate=recreate_mode) as batch_op:
        batch_op.drop_index("ix_violations_audit_turn")
        batch_op.drop_index("ix_violations_finding_id")
        batch_op.drop_column("end_char")
        batch_op.drop_column("start_char")
        batch_op.drop_column("finding_id")

    with op.batch_alter_table("audit_reports", recreate=recreate_mode) as batch_op:
        batch_op.drop_index("ix_audit_reports_conv_fp")
        batch_op.drop_index("ix_audit_reports_status_created")
        batch_op.drop_index("ix_audit_reports_created_at")
        batch_op.drop_index("ix_audit_reports_execution_fingerprint")
        batch_op.drop_index("ix_audit_reports_audit_status")
        batch_op.drop_constraint("uq_audit_reports_conv_idempotency", type_="unique")
        batch_op.drop_column("completed_at")
        batch_op.drop_column("created_at")
        batch_op.drop_column("analyzer_statuses_json")
        batch_op.drop_column("execution_fingerprint")
        batch_op.drop_column("idempotency_key")
        batch_op.drop_column("ai_error_code")
        batch_op.drop_column("ai_status")
        batch_op.drop_column("indeterminate_count")
        batch_op.drop_column("recommended_action")
        batch_op.drop_column("scoring_version")
        batch_op.drop_column("audit_status")
        batch_op.create_unique_constraint(
            "uq_audit_reports_conversation_id",
            ["conversation_id"],
        )
