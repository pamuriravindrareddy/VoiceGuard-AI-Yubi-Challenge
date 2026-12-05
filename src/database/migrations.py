"""Startup schema reconciliation: keep the live database in step with the Alembic migrations.

`Base.metadata.create_all()` alone is not enough for a long-lived database: it never alters
existing tables and never records an Alembic revision. A database created by an older build
(or by `create_all` before migrations were run) therefore ends up with stale tables, and every
query touching the new columns fails with "no such column" -> HTTP 500 on the dashboard.

`ensure_database_schema()` brings any database to the Alembic head revision without deleting
data:

* empty database                   -> `alembic upgrade head`
* database with `alembic_version`  -> `alembic upgrade head` (no-op when already current)
* tables but no `alembic_version`  -> detect the schema generation, `stamp` it, then upgrade

File-based SQLite databases are backed up with the SQLite online-backup API before any
migration step changes them.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, inspect

from src.core.logging import get_logger
from src.database.connection import Base

logger = get_logger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_ALEMBIC_DIR = _PROJECT_ROOT / "alembic"
_BASELINE_REVISION = "0001_initial_schema"


class DatabaseSchemaError(RuntimeError):
    """Raised when the database schema cannot be reconciled with the ORM models."""


def _is_memory_sqlite(engine: Engine) -> bool:
    url = engine.url
    return url.get_backend_name() == "sqlite" and url.database in (None, "", ":memory:")


def _alembic_config(engine: Engine) -> Config:
    # No ini file on purpose: env.py would otherwise call logging.fileConfig() and
    # replace the application's logging configuration at runtime.
    cfg = Config()
    cfg.set_main_option("script_location", str(_ALEMBIC_DIR))
    url = engine.url.render_as_string(hide_password=False)
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


def _current_revision(engine: Engine) -> str | None:
    with engine.connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()


def _backup_sqlite(engine: Engine, reason: str) -> Path | None:
    """Copy a file-based SQLite database next to itself before migrating it."""
    if engine.url.get_backend_name() != "sqlite" or _is_memory_sqlite(engine):
        return None
    db_path = Path(engine.url.database)  # type: ignore[arg-type]
    if not db_path.exists() or db_path.stat().st_size == 0:
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = db_path.with_name(f"{db_path.name}.pre-migration-{stamp}.bak")
    src = sqlite3.connect(str(db_path))
    try:
        dst = sqlite3.connect(str(backup_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    logger.warning(
        "Database backed up before schema migration",
        extra={"backup_path": str(backup_path), "reason": reason},
    )
    return backup_path


def find_schema_drift(engine: Engine) -> dict[str, list[str]]:
    """Return ORM tables/columns that are missing from the live database ({} when in sync)."""
    inspector = inspect(engine)
    live_tables = set(inspector.get_table_names())
    missing: dict[str, list[str]] = {}
    for table_name, table in Base.metadata.tables.items():
        if table_name not in live_tables:
            missing[table_name] = ["<table>"]
            continue
        live_cols = {col["name"] for col in inspector.get_columns(table_name)}
        absent = sorted(col.name for col in table.columns if col.name not in live_cols)
        if absent:
            missing[table_name] = absent
    return missing


def ensure_database_schema(engine: Engine) -> str:
    """Migrate the database behind ``engine`` to the Alembic head revision.

    Returns a short description of the action taken. Raises ``DatabaseSchemaError`` if the
    schema still does not match the ORM models afterwards, so the app fails fast at startup
    instead of serving HTTP 500 responses.
    """
    import src.models.audit  # noqa: F401  # Register all ORM models on Base.metadata

    if _is_memory_sqlite(engine):
        # Throwaway in-memory databases (tests) have no history to migrate.
        Base.metadata.create_all(bind=engine)
        return "created in-memory schema"

    cfg = _alembic_config(engine)
    head = ScriptDirectory.from_config(cfg).get_current_head()
    inspector = inspect(engine)
    live_tables = set(inspector.get_table_names())
    model_tables = set(Base.metadata.tables)
    current = _current_revision(engine) if "alembic_version" in live_tables else None

    if current == head:
        action = "already at head"
    elif current is not None:
        _backup_sqlite(engine, f"upgrade {current} -> {head}")
        command.upgrade(cfg, "head")
        action = f"upgraded {current} -> {head}"
    elif not (live_tables & model_tables):
        command.upgrade(cfg, "head")
        action = f"created schema at {head}"
    else:
        # Tables exist but were never stamped by Alembic (created via create_all()).
        audit_cols = (
            {col["name"] for col in inspector.get_columns("audit_reports")}
            if "audit_reports" in live_tables
            else set()
        )
        if "audit_reports" in live_tables and "audit_status" not in audit_cols:
            # Pre-Phase-8 layout: adopt it as the baseline revision, then upgrade.
            _backup_sqlite(engine, "unversioned legacy schema")
            command.stamp(cfg, _BASELINE_REVISION)
            command.upgrade(cfg, "head")
            action = f"adopted legacy schema as {_BASELINE_REVISION} and upgraded to {head}"
        else:
            # Current layout created by create_all(): add any missing tables and stamp head.
            Base.metadata.create_all(bind=engine)
            command.stamp(cfg, "head")
            action = f"stamped existing schema as {head}"

    drift = find_schema_drift(engine)
    if drift:
        raise DatabaseSchemaError(
            "Database schema does not match the application models after migration: "
            f"{drift}. Run 'alembic -c alembic.ini upgrade head' and check the database URL."
        )
    logger.info("Database schema verified", extra={"revision": head, "action": action})
    return action
