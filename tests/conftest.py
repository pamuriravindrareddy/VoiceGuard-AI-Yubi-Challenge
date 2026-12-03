"""Shared pytest fixtures for VoiceGuard-AI tests."""

from collections.abc import Generator
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from src.core.config import Settings
from src.database.connection import create_db_engine, get_db, init_db
from src.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Provide isolated SQLite settings per test without external DB dependencies."""
    db_file = tmp_path / "test_voiceguard.db"
    return Settings(
        environment="test",
        database_url=f"sqlite:///{db_file.as_posix()}",
        auto_create_tables=False,
        ai_provider="disabled",
    )


@pytest.fixture()
def db_engine(test_settings: Settings) -> Generator[Engine, None, None]:
    """Create and tear down an isolated SQLite engine with schema initialized."""
    engine = create_db_engine(test_settings.normalized_database_url, settings=test_settings)
    init_db(target_engine=engine)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def db_session(db_engine: Engine) -> Generator[Session, None, None]:
    """Yield an isolated SQLAlchemy session backed by the test engine."""
    testing_session = sessionmaker(
        bind=db_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    session = testing_session()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(test_settings: Settings, db_session: Session) -> Generator[TestClient, None, None]:
    """FastAPI TestClient wired to the isolated test database session."""
    app = create_app(custom_settings=test_settings)

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
