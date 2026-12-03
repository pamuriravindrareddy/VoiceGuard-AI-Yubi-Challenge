"""Unit tests for the FastAPI /health and /api/v1/health endpoints."""

from fastapi.testclient import TestClient

from src.api.routes import health as health_route


def test_health_endpoints_return_ok_with_sqlite(client: TestClient) -> None:
    """Both /health and /api/v1/health verify live DB connectivity."""
    for path in ("/health", "/api/v1/health"):
        response = client.get(path)
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert body["app_name"] == "VoiceGuard-AI"
        assert body["database_status"] == "ok"
        assert body["database_backend"] == "sqlite"
        assert body["ai_provider"] == "disabled"


def test_health_endpoint_returns_503_when_db_unavailable(
    client: TestClient, monkeypatch
) -> None:
    """Health check reports degraded 503 if database probe fails."""
    monkeypatch.setattr(health_route, "check_database_health", lambda _db: False)
    response = client.get("/health")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["database_status"] == "unavailable"
