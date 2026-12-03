"""Database engine, session management, and health checks for PostgreSQL and SQLite."""

from collections.abc import Generator
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from src.core.config import Settings, get_settings


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""


def create_db_engine(database_url: str, *, echo: bool = False, settings: Settings | None = None) -> Engine:
    """Create a SQLAlchemy engine tuned for either SQLite (local/test) or PostgreSQL (prod)."""
    cfg = settings or get_settings()
    normalized_url = database_url.strip()
    if normalized_url.startswith("postgres://"):
        normalized_url = "postgresql+psycopg://" + normalized_url[len("postgres://") :]
    elif normalized_url.startswith("postgresql://"):
        normalized_url = "postgresql+psycopg://" + normalized_url[len("postgresql://") :]

    engine_kwargs: dict[str, Any] = {
        "echo": echo,
        "future": True,
    }

    if normalized_url.startswith("sqlite"):
        connect_args: dict[str, Any] = {"check_same_thread": False}
        engine_kwargs["connect_args"] = connect_args
        if normalized_url in {"sqlite://", "sqlite:///:memory:"}:
            engine_kwargs["poolclass"] = StaticPool
    else:
        engine_kwargs["pool_pre_ping"] = True
        engine_kwargs["pool_size"] = cfg.db_pool_size
        engine_kwargs["max_overflow"] = cfg.db_max_overflow

    engine = create_engine(normalized_url, **engine_kwargs)

    if normalized_url.startswith("sqlite"):
        is_memory = normalized_url in {"sqlite://", "sqlite:///:memory:"}

        @event.listens_for(engine, "connect")
        def _configure_sqlite_connection(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            if not is_memory:
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

    return engine


_default_settings = get_settings()
engine = create_db_engine(
    _default_settings.normalized_database_url,
    echo=_default_settings.database_echo,
    settings=_default_settings,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(target_engine: Engine | None = None) -> None:
    """Create database tables from ORM metadata (used for local dev and tests)."""
    import src.models.audit  # noqa: F401  # Ensure all ORM models are registered on Base.metadata

    Base.metadata.create_all(bind=target_engine or engine)


def check_database_health(db: Session) -> bool:
    """Verify database connectivity with a minimal lightweight query."""
    try:
        db.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
