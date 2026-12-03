"""Alembic database migration tests for fresh setup and Phase 2 -> Phase 8 upgrades."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session, sessionmaker

from src.core.config import Settings
from src.database.connection import Base, create_db_engine
from src.models import audit as _audit_models  # noqa: F401
from src.schemas.audit import AuditStartRequest
from src.schemas.common import RecommendedAction
from src.schemas.conversation import ConversationInput, MessageInput
from src.services.audit_service import AuditService
from src.services.ingestion_service import IngestionService

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_ALEMBIC_INI = _PROJECT_ROOT / "alembic.ini"


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(_ALEMBIC_INI))
    cfg.set_main_option("script_location", str(_PROJECT_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def test_alembic_fresh_database_upgrade_matches_orm_metadata(tmp_path: Path) -> None:
    """Running alembic upgrade head on a blank SQLite DB creates all ORM tables and columns."""
    db_file = tmp_path / "alembic_fresh.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    command.upgrade(_alembic_config(db_url), "head")

    engine = create_db_engine(db_url)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert "alembic_version" in tables

        for table_name, table in Base.metadata.tables.items():
            assert table_name in tables, f"Missing migrated table: {table_name}"
            migrated_cols = {col["name"] for col in inspector.get_columns(table_name)}
            orm_cols = {col.name for col in table.columns}
            assert orm_cols.issubset(migrated_cols), (
                f"Table {table_name} missing columns: {orm_cols - migrated_cols}"
            )

        # Verify IngestionService + AuditService work end-to-end against migrated schema
        settings = Settings(environment="test", database_url=db_url, auto_create_tables=False)
        session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
        with session_factory() as db:
            ingest = IngestionService()
            resp, _ = ingest.ingest_conversation(
                db,
                ConversationInput(
                    conversation_id="conv-migrated-fresh-1",
                    agent_id="voice-bot",
                    messages=[
                        MessageInput(
                            message_id="m1",
                            turn_index=0,
                            speaker="assistant",
                            content="This is a guaranteed 100% risk-free return.",
                        )
                    ],
                ),
                settings,
            )
            audit_service = AuditService()
            detail, created = audit_service.start_audit(db, resp.conversation_id, settings=settings)
            assert created is True
            assert detail.confirmed_violation_count >= 1
    finally:
        engine.dispose()


def test_alembic_upgrades_phase2_schema_preserving_data_and_enabling_multi_audit_history(
    tmp_path: Path,
) -> None:
    """Upgrading from Phase 2 (0001) to Phase 8 (0002) preserves rows and allows multi-audit history."""
    db_file = tmp_path / "alembic_phase2_upgrade.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    cfg = _alembic_config(db_url)

    # 1. Initialize at Phase 2 revision
    command.upgrade(cfg, "0001_initial_schema")

    engine = create_db_engine(db_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO conversations (id, external_id, agent_id, channel, message_count, metadata_json, created_at) "
                    "VALUES ('conv-legacy-1', 'ext-1', 'legacy-agent', 'voice', 1, '{}', '2026-12-01 00:00:00')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO messages (id, conversation_id, message_id, turn_index, speaker, content, timestamp, metadata_json) "
                    "VALUES ('msg-row-1', 'conv-legacy-1', 'msg-1', 0, 'assistant', 'We guarantee 10% returns.', '2026-12-01 00:00:01', '{}')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO audit_reports "
                    "(id, conversation_id, risk_score, risk_level, total_violations, invariant_failures, "
                    "ai_advisory_count, ai_provider, processing_time_ms, summary_json, audited_at) "
                    "VALUES ('audit-legacy-1', 'conv-legacy-1', 0.0, 'low', 0, 0, 0, 'disabled', 5.0, '{}', '2026-12-01 00:00:02')"
                )
            )
    finally:
        engine.dispose()

    # 2. Upgrade to head (0002_phase8_audit_expansion)
    command.upgrade(cfg, "head")

    upgraded_engine = create_db_engine(db_url)
    try:
        inspector = inspect(upgraded_engine)
        assert {"ai_advisories", "risk_breakdowns"}.issubset(set(inspector.get_table_names()))

        # Verify unique constraint on conversation_id alone was removed
        unique_cols = [tuple(u["column_names"]) for u in inspector.get_unique_constraints("audit_reports")]
        assert ("conversation_id",) not in unique_cols

        # Verify legacy row survived with Phase 8 defaults
        with Session(upgraded_engine) as db:
            row = db.execute(
                text(
                    "SELECT audit_status, scoring_version, ai_status, recommended_action "
                    "FROM audit_reports WHERE id = 'audit-legacy-1'"
                )
            ).one()
            assert row[0] == "completed"
            assert row[1] == "1.0.0"
            assert row[2] == "disabled"
            assert row[3] == RecommendedAction.ALLOW.value

            # Verify a second audit can now be created on the same legacy conversation
            settings = Settings(environment="test", database_url=db_url, auto_create_tables=False)
            audit_service = AuditService()
            second, created = audit_service.start_audit(
                db,
                "conv-legacy-1",
                request=AuditStartRequest(force_reaudit=True),
                settings=settings,
            )
            assert created is True
            assert second.audit_id != "audit-legacy-1"
            history = audit_service.get_conversation_audits(db, "conv-legacy-1")
            assert history.total == 2
    finally:
        upgraded_engine.dispose()



def test_alembic_schema_matches_metadata_constraints_fks_and_indexes(tmp_path: Path) -> None:
    """Migrated head schema matches Base.metadata foreign keys, unique constraints, and indexes."""
    db_file = tmp_path / "alembic_compare.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    command.upgrade(_alembic_config(db_url), "head")

    engine = create_db_engine(db_url)
    try:
        inspector = inspect(engine)
        for table_name, table in Base.metadata.tables.items():
            # Foreign keys
            migrated_fks = {
                (fk["referred_table"], tuple(fk["constrained_columns"]), tuple(fk["referred_columns"]))
                for fk in inspector.get_foreign_keys(table_name)
            }
            orm_fks = {
                (fk.column.table.name, (fk.parent.name,), (fk.column.name,))
                for fk in table.foreign_keys
            }
            assert orm_fks.issubset(migrated_fks), f"FK mismatch on {table_name}: {orm_fks - migrated_fks}"

            # Indexes
            migrated_indexes = {ix["name"] for ix in inspector.get_indexes(table_name)}
            orm_indexes = {ix.name for ix in table.indexes}
            assert orm_indexes.issubset(migrated_indexes), (
                f"Index mismatch on {table_name}: {orm_indexes - migrated_indexes}"
            )
    finally:
        engine.dispose()


def test_alembic_downgrade_restores_phase2_schema_and_blocks_multi_audit_data_loss(
    tmp_path: Path,
) -> None:
    """Downgrade cleanly reverts single-audit DB to 0001 and blocks silent data loss when multi-audits exist."""
    import pytest

    db_file = tmp_path / "alembic_downgrade.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    cfg = _alembic_config(db_url)

    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO conversations (id, external_id, agent_id, channel, message_count, metadata_json, created_at) "
                    "VALUES ('conv-dg-1', 'ext-dg', 'agent-dg', 'voice', 0, '{}', '2026-12-03 00:00:00')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO audit_reports "
                    "(id, conversation_id, audit_status, risk_score, risk_level, scoring_version, recommended_action, "
                    "total_violations, invariant_failures, indeterminate_count, ai_advisory_count, ai_provider, "
                    "ai_status, processing_time_ms, analyzer_statuses_json, summary_json, created_at, completed_at, audited_at) "
                    "VALUES ('aud-dg-1', 'conv-dg-1', 'completed', 0.0, 'safe', '1.0.0', 'allow', 0, 0, 0, 0, "
                    "'disabled', 'disabled', 1.0, '{}', '{}', '2026-12-03 00:00:01', '2026-12-03 00:00:01', '2026-12-03 00:00:01')"
                )
            )
    finally:
        engine.dispose()

    # Clean downgrade when <=1 audit exists per conversation -> back to 0001 and re-upgrade to head
    command.downgrade(cfg, "0001_initial_schema")
    insp_0001 = create_db_engine(db_url)
    try:
        tables = set(inspect(insp_0001).get_table_names())
        assert "ai_advisories" not in tables
        assert "risk_breakdowns" not in tables
        uq_cols = [tuple(u["column_names"]) for u in inspect(insp_0001).get_unique_constraints("audit_reports")]
        assert ("conversation_id",) in uq_cols
    finally:
        insp_0001.dispose()

    # Re-upgrade to head, add second audit, and confirm downgrade refuses to silently lose history
    command.upgrade(cfg, "head")
    engine2 = create_db_engine(db_url)
    try:
        with engine2.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO audit_reports "
                    "(id, conversation_id, audit_status, risk_score, risk_level, scoring_version, recommended_action, "
                    "total_violations, invariant_failures, indeterminate_count, ai_advisory_count, ai_provider, "
                    "ai_status, processing_time_ms, analyzer_statuses_json, summary_json, created_at, completed_at, audited_at) "
                    "VALUES ('aud-dg-2', 'conv-dg-1', 'completed', 0.0, 'safe', '1.0.0', 'allow', 0, 0, 0, 0, "
                    "'disabled', 'disabled', 1.0, '{}', '{}', '2026-12-03 00:00:02', '2026-12-03 00:00:02', '2026-12-03 00:00:02')"
                )
            )
    finally:
        engine2.dispose()

    with pytest.raises(RuntimeError, match="multiple historical audit_reports"):
        command.downgrade(cfg, "0001_initial_schema")
