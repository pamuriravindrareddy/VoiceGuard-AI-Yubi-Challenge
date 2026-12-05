"""Regression tests for the dashboard HTTP 500 caused by stale / unversioned database schemas.

Before the fix, startup only ran ``Base.metadata.create_all()``, which leaves existing tables
untouched. A database created by an older build kept the pre-Phase-8 ``audit_reports`` table,
so ``GET /api/v1/audits`` failed with "no such column" -> HTTP 500 on the dashboard, and a
database created by ``create_all`` could not be upgraded by Alembic ("table already exists").
"""

from collections.abc import Generator
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import Engine, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from src.core.config import Settings, get_settings
from src.database.connection import create_db_engine, get_db, init_db
from src.database.migrations import ensure_database_schema, find_schema_drift
from src.main import create_app

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_HEAD = "0002_phase8_audit_expansion"


def _alembic_config(db_url: str | None = None) -> Config:
    cfg = Config(str(_PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_PROJECT_ROOT / "alembic"))
    if db_url:
        cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def _revision(engine: Engine) -> str | None:
    with engine.connect() as conn:
        row = conn.execute(text("SELECT version_num FROM alembic_version")).first()
    return row[0] if row else None


def _client_for(engine: Engine, db_url: str) -> Generator[TestClient, None, None]:
    settings = Settings(environment="test", database_url=db_url, auto_create_tables=False)
    app = create_app(custom_settings=settings)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    def _db() -> Generator[Session, None, None]:
        with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _db
    with TestClient(app) as client:
        yield client


def _seed_legacy_rows(engine: Engine) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO conversations (id, external_id, agent_id, channel, message_count, metadata_json, created_at) "
                "VALUES ('conv-old-1', 'ext-1', 'old-agent', 'voice', 1, '{}', '2026-12-01 00:00:00')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO messages (id, conversation_id, message_id, turn_index, speaker, content, timestamp, metadata_json) "
                "VALUES ('row-1', 'conv-old-1', 'm1', 0, 'assistant', 'Hello there.', '2026-12-01 00:00:01', '{}')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO audit_reports (id, conversation_id, risk_score, risk_level, total_violations, "
                "invariant_failures, ai_advisory_count, ai_provider, processing_time_ms, summary_json, audited_at) "
                "VALUES ('audit-old-1', 'conv-old-1', 12.5, 'low', 0, 0, 0, 'disabled', 3.0, '{}', '2026-12-01 00:00:02')"
            )
        )


@pytest.fixture()
def legacy_db(tmp_path: Path) -> Generator[tuple[Engine, str, Path], None, None]:
    """A database on the pre-Phase-8 schema (revision 0001) holding one audited conversation."""
    db_file = tmp_path / "legacy.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    command.upgrade(_alembic_config(db_url), "0001_initial_schema")
    engine = create_db_engine(db_url)
    _seed_legacy_rows(engine)
    try:
        yield engine, db_url, db_file
    finally:
        engine.dispose()


def test_stale_schema_reproduces_dashboard_500_with_clear_error(legacy_db) -> None:
    """Without migration the audits listing fails; the error now names the real cause."""
    engine, db_url, _ = legacy_db
    init_db(target_engine=engine)  # the old startup behaviour: create_all only
    for client in _client_for(engine, db_url):
        resp = client.get("/api/v1/audits", params={"page": 1, "page_size": 100})
        assert resp.status_code == 500
        assert resp.json()["error"]["code"] == "database_schema_outdated"


def test_startup_migrates_legacy_versioned_database_and_keeps_data(legacy_db) -> None:
    engine, db_url, db_file = legacy_db

    action = ensure_database_schema(engine)

    assert "upgraded" in action
    assert _revision(engine) == _HEAD
    assert find_schema_drift(engine) == {}
    backups = list(db_file.parent.glob("legacy.db.pre-migration-*.bak"))
    assert len(backups) == 1

    for client in _client_for(engine, db_url):
        audits = client.get("/api/v1/audits", params={"page": 1, "page_size": 100})
        assert audits.status_code == 200
        assert [a["audit_id"] for a in audits.json()["items"]] == ["audit-old-1"]
        convs = client.get("/api/v1/conversations", params={"page": 1, "page_size": 1})
        assert convs.status_code == 200
        assert convs.json()["total"] == 1


def test_startup_adopts_unversioned_legacy_schema(tmp_path: Path) -> None:
    """Old-layout tables without alembic_version are stamped as 0001 and upgraded."""
    db_file = tmp_path / "unversioned_legacy.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    command.upgrade(_alembic_config(db_url), "0001_initial_schema")
    engine = create_db_engine(db_url)
    try:
        _seed_legacy_rows(engine)
        with engine.begin() as conn:
            conn.execute(text("DROP TABLE alembic_version"))

        action = ensure_database_schema(engine)

        assert "adopted legacy schema" in action
        assert _revision(engine) == _HEAD
        assert find_schema_drift(engine) == {}
        with engine.connect() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM audit_reports")).scalar() == 1
    finally:
        engine.dispose()


def test_create_all_database_is_stamped_so_alembic_can_upgrade(tmp_path: Path) -> None:
    """A DB built by create_all() must not break a later `alembic upgrade head`."""
    db_file = tmp_path / "create_all.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    engine = create_db_engine(db_url)
    try:
        init_db(target_engine=engine)
        assert "alembic_version" not in inspect(engine).get_table_names()

        assert "stamped" in ensure_database_schema(engine)
        assert _revision(engine) == _HEAD

        command.upgrade(_alembic_config(db_url), "head")  # previously: "table already exists"
        assert ensure_database_schema(engine) == "already at head"
    finally:
        engine.dispose()


def test_fresh_database_is_created_at_head(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'fresh.db').as_posix()}"
    engine = create_db_engine(db_url)
    try:
        assert "created schema" in ensure_database_schema(engine)
        assert _revision(engine) == _HEAD
        assert find_schema_drift(engine) == {}
        assert not list(tmp_path.glob("*.bak"))
    finally:
        engine.dispose()


def test_alembic_cli_uses_database_url_from_settings(tmp_path: Path, monkeypatch) -> None:
    """alembic.ini no longer hardcodes a URL, so Alembic migrates the DB the API uses."""
    db_file = tmp_path / "from_env.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    get_settings.cache_clear()
    try:
        command.upgrade(_alembic_config(), "head")
    finally:
        get_settings.cache_clear()
    assert db_file.exists()
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        assert _revision(engine) == _HEAD
    finally:
        engine.dispose()
