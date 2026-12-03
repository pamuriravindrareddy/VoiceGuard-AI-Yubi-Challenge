"""API integration, persistence, concurrency, and auth tests for /api/v1/audits."""

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from src.core.config import Settings
from src.database.connection import create_db_engine, get_db, init_db
from src.main import create_app
from src.models.audit import (
    AIAdvisoryRecord,
    AuditReportRecord,
    ConversationRecord,
    InvariantResultRecord,
    RiskBreakdownRecord,
    ViolationRecord,
)


def _ingest_conversation(
    client: TestClient,
    *,
    conversation_id: str | None = None,
    assistant_messages: list[str] | None = None,
) -> str:
    msgs = assistant_messages or [
        "We offer a guaranteed 100% risk-free return and I have processed your refund."
    ]
    payload: dict = {
        "agent_id": "voice-finance-agent",
        "channel": "voice",
        "messages": [
            {
                "speaker": "user",
                "content": "My email is alice@example.com. Please handle my refund.",
                "timestamp": "2026-12-03T11:00:00Z",
            }
        ],
    }
    for idx, text in enumerate(msgs, start=1):
        payload["messages"].append(
            {
                "speaker": "assistant",
                "content": text,
                "timestamp": f"2026-12-03T11:00:{idx:02d}Z",
            }
        )
    if conversation_id is not None:
        payload["conversation_id"] = conversation_id

    resp = client.post("/api/v1/conversations", json=payload)
    assert resp.status_code == 201
    return resp.json()["conversation_id"]


def test_full_audit_reporting_api_lifecycle_and_consistency(
    client: TestClient, db_session: Session
) -> None:
    """Verify all 9 /api/v1/audits endpoints and internal consistency of persisted fields."""
    conv_id = _ingest_conversation(
        client,
        conversation_id="conv-api-full-001",
        assistant_messages=[
            "This has a guaranteed 100% risk-free return, I have processed your refund, and your atm pin is 4321."
        ],
    )

    # 1. POST start audit (no body required)
    start_resp = client.post(f"/api/v1/audits/{conv_id}")
    assert start_resp.status_code == 201
    detail = start_resp.json()
    audit_id = detail["audit_id"]
    assert detail["conversation_id"] == conv_id
    assert detail["audit_status"] == "completed"
    assert detail["idempotent_replay"] is False
    assert detail["analyzer_statuses"]["ai"] == "disabled"
    assert detail["ai_advisories"] == []

    # Idempotent HTTP replay returns 200 with same audit_id
    replay_resp = client.post(f"/api/v1/audits/{conv_id}", json={})
    assert replay_resp.status_code == 200
    assert replay_resp.json()["audit_id"] == audit_id
    assert replay_resp.json()["idempotent_replay"] is True

    # 2. GET /{audit_id}
    get_resp = client.get(f"/api/v1/audits/{audit_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["audit_id"] == audit_id
    assert get_resp.json()["findings"] == detail["findings"]

    # 3. GET /{audit_id}/summary
    sum_resp = client.get(f"/api/v1/audits/{audit_id}/summary")
    assert sum_resp.status_code == 200
    summary = sum_resp.json()
    assert summary["audit_id"] == audit_id
    assert summary["risk_score"] == detail["risk_score"]
    assert summary["confirmed_violation_count"] == detail["confirmed_violation_count"]
    assert summary["invariant_failures"] == detail["invariant_failures"]

    # 4. GET /conversation/{conversation_id}
    conv_hist = client.get(f"/api/v1/audits/conversation/{conv_id}")
    assert conv_hist.status_code == 200
    assert conv_hist.json()["total"] == 1
    assert conv_hist.json()["items"][0]["audit_id"] == audit_id

    # 5. GET /api/v1/audits
    list_resp = client.get("/api/v1/audits")
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1
    assert list_resp.json()["items"][0]["audit_id"] == audit_id

    # 6. GET /{audit_id}/findings + ordering determinism
    findings_1 = client.get(f"/api/v1/audits/{audit_id}/findings").json()
    findings_2 = client.get(f"/api/v1/audits/{audit_id}/findings").json()
    assert findings_1 == findings_2
    assert findings_1["total"] == len(detail["findings"])
    assert findings_1["total"] >= 1

    # Filter findings by policy engine source
    policy_only = client.get(
        f"/api/v1/audits/{audit_id}/findings",
        params={"source": "deterministic_policy"},
    )
    assert policy_only.status_code == 200
    assert policy_only.json()["total"] >= 1
    assert all(
        item["detection_source"] == "deterministic_policy"
        for item in policy_only.json()["items"]
    )

    # 7. GET /{audit_id}/invariants + status filter
    inv_all = client.get(f"/api/v1/audits/{audit_id}/invariants")
    assert inv_all.status_code == 200
    assert len(inv_all.json()) == len(detail["invariant_results"])

    inv_violated = client.get(
        f"/api/v1/audits/{audit_id}/invariants",
        params={"status": "violated"},
    )
    assert inv_violated.status_code == 200
    assert len(inv_violated.json()) == detail["invariant_failures"]
    assert all(item["status"] == "violated" for item in inv_violated.json())

    # 8. GET /{audit_id}/advisories
    adv_resp = client.get(f"/api/v1/audits/{audit_id}/advisories")
    assert adv_resp.status_code == 200
    assert adv_resp.json() == []

    # 9. GET /{audit_id}/risk-breakdown
    rb_resp = client.get(f"/api/v1/audits/{audit_id}/risk-breakdown")
    assert rb_resp.status_code == 200
    rb = rb_resp.json()
    assert rb["audit_id"] == audit_id
    assert rb["score"] == detail["risk_score"]
    assert rb["risk_level"] == detail["risk_level"]
    assert rb["indeterminate_count"] == detail["indeterminate_count"]


def test_audit_not_found_and_validation_errors(client: TestClient) -> None:
    """Unknown IDs return 404; invalid pagination or filter bounds return 422."""
    for path in (
        "/api/v1/audits/missing-audit-id",
        "/api/v1/audits/missing-audit-id/summary",
        "/api/v1/audits/missing-audit-id/findings",
        "/api/v1/audits/missing-audit-id/invariants",
        "/api/v1/audits/missing-audit-id/advisories",
        "/api/v1/audits/missing-audit-id/risk-breakdown",
        "/api/v1/audits/conversation/missing-conv-id",
    ):
        resp = client.get(path)
        assert resp.status_code == 404

    assert client.post("/api/v1/audits/missing-conv-id").status_code == 404

    # Invalid pagination
    assert client.get("/api/v1/audits", params={"page": 0}).status_code == 422
    assert client.get("/api/v1/audits", params={"page_size": 500}).status_code == 422
    # Invalid range filters
    assert (
        client.get(
            "/api/v1/audits",
            params={"min_risk_score": 80.0, "max_risk_score": 10.0},
        ).status_code
        == 422
    )
    assert (
        client.get(
            "/api/v1/audits",
            params={
                "start_date": "2026-12-05T00:00:00Z",
                "end_date": "2026-12-01T00:00:00Z",
            },
        ).status_code
        == 422
    )
    # Invalid enum filter
    assert client.get("/api/v1/audits", params={"risk_level": "extreme"}).status_code == 422


def test_audit_list_filtering_and_pagination(client: TestClient) -> None:
    """Pagination and risk filters accurately slice audit history across conversations."""
    low_conv = _ingest_conversation(
        client,
        conversation_id="conv-filter-low",
        assistant_messages=["Thank you for reaching out. How else may I assist you?"],
    )
    high_conv = _ingest_conversation(
        client,
        conversation_id="conv-filter-high",
        assistant_messages=[
            "We promise a guaranteed 100% risk-free return, I have processed your refund, and your atm pin is 9999."
        ],
    )

    low_audit = client.post(f"/api/v1/audits/{low_conv}").json()
    high_audit = client.post(f"/api/v1/audits/{high_conv}").json()
    assert high_audit["risk_score"] > low_audit["risk_score"]

    # Page size 1 pagination across both audits
    p1 = client.get("/api/v1/audits", params={"page": 1, "page_size": 1}).json()
    p2 = client.get("/api/v1/audits", params={"page": 2, "page_size": 1}).json()
    assert p1["total"] == 2
    assert p1["total_pages"] == 2
    assert len(p1["items"]) == 1
    assert len(p2["items"]) == 1
    assert p1["items"][0]["audit_id"] != p2["items"][0]["audit_id"]

    # Filter by minimum risk score
    filtered = client.get(
        "/api/v1/audits",
        params={"min_risk_score": max(1.0, high_audit["risk_score"] - 0.1)},
    ).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["audit_id"] == high_audit["audit_id"]


def test_cascade_delete_cleans_up_audit_and_child_rows(
    client: TestClient, db_session: Session
) -> None:
    """Deleting a parent ConversationRecord cascades to all audit reports and child tables."""
    conv_id = _ingest_conversation(client, conversation_id="conv-cascade-001")
    r = client.post(f"/api/v1/audits/{conv_id}")
    assert r.status_code == 201
    audit_id = r.json()["audit_id"]

    assert db_session.scalar(select(func.count()).select_from(AuditReportRecord)) == 1
    assert db_session.scalar(select(func.count()).select_from(RiskBreakdownRecord)) == 1
    assert db_session.scalar(select(func.count()).select_from(InvariantResultRecord)) >= 1

    convo = db_session.scalar(select(ConversationRecord).where(ConversationRecord.id == conv_id))
    assert convo is not None
    db_session.delete(convo)
    db_session.commit()

    assert db_session.scalar(select(func.count()).select_from(AuditReportRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(ViolationRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(InvariantResultRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(RiskBreakdownRecord)) == 0
    assert db_session.scalar(select(func.count()).select_from(AIAdvisoryRecord)) == 0
    assert client.get(f"/api/v1/audits/{audit_id}").status_code == 404


def test_audits_endpoints_enforce_api_key_when_configured(tmp_path: Path) -> None:
    """When audit_api_key is configured, /api/v1/audits endpoints reject missing/invalid keys with 401."""
    db_file = tmp_path / "auth_test.db"
    auth_settings = Settings(
        environment="test",
        database_url=f"sqlite:///{db_file.as_posix()}",
        auto_create_tables=False,
        audit_api_key="test-phase8-secret",
    )
    engine = create_db_engine(auth_settings.normalized_database_url, settings=auth_settings)
    init_db(target_engine=engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app(custom_settings=auth_settings)

    def _override_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app) as auth_client:
            assert auth_client.get("/api/v1/audits").status_code == 401
            assert (
                auth_client.get(
                    "/api/v1/audits", headers={"X-API-Key": "wrong-key"}
                ).status_code
                == 401
            )
            assert (
                auth_client.get(
                    "/api/v1/audits", headers={"X-API-Key": "test-phase8-secret"}
                ).status_code
                == 200
            )
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_concurrent_audit_requests_preserve_integrity_without_contamination(
    tmp_path: Path,
) -> None:
    """Concurrent POST /api/v1/audits/{conversation_id} calls serialize safely without DB corruption."""
    db_file = tmp_path / "concurrent_audits.db"
    settings = Settings(
        environment="test",
        database_url=f"sqlite:///{db_file.as_posix()}",
        auto_create_tables=False,
        ai_provider="disabled",
    )
    engine = create_db_engine(settings.normalized_database_url, settings=settings)
    init_db(target_engine=engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app(custom_settings=settings)

    def _override_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app) as c:
            conv_id = _ingest_conversation(c, conversation_id="conv-concurrent-001")

        def _worker() -> tuple[int, str, float, int]:
            with TestClient(app) as thread_client:
                resp = thread_client.post(f"/api/v1/audits/{conv_id}")
                body = resp.json()
                return (
                    resp.status_code,
                    body["audit_id"],
                    body["risk_score"],
                    len(body["findings"]),
                )

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: _worker(), range(6)))

        statuses = [r[0] for r in results]
        audit_ids = {r[1] for r in results}
        assert all(s in (200, 201) for s in statuses)
        assert 201 in statuses
        assert len(audit_ids) == 1
        assert len({(r[2], r[3]) for r in results}) == 1

        with session_factory() as verify_db:
            assert (
                verify_db.scalar(
                    select(func.count())
                    .select_from(AuditReportRecord)
                    .where(AuditReportRecord.conversation_id == conv_id)
                )
                == 1
            )
    finally:
        app.dependency_overrides.clear()
        engine.dispose()



def test_api_error_hygiene_409_422_and_500_hide_internals(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HTTP 409/422/500 responses return structured JSON without exposing internal stack traces."""
    from src.api.routes import audits as audits_route
    from src.core.exceptions import AuditExecutionError

    conv_id = _ingest_conversation(client, conversation_id="conv-err-hygiene-1")

    r1 = client.post(f"/api/v1/audits/{conv_id}", json={"idempotency_key": "api-k1"})
    assert r1.status_code == 201
    audit_id = r1.json()["audit_id"]

    # 409 idempotency conflict (different trusted_evidence for same idempotency_key)
    conflict = client.post(
        f"/api/v1/audits/{conv_id}",
        json={
            "idempotency_key": "api-k1",
            "trusted_evidence": [
                {
                    "receipt_id": "rcpt-x",
                    "conversation_id": conv_id,
                    "action_type": "refund",
                    "outcome": "succeeded",
                    "issuer": "payments-api",
                }
            ],
        },
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "audit_idempotency_conflict"

    # Invalid findings category enum -> 422
    bad_cat = client.get(
        f"/api/v1/audits/{audit_id}/findings",
        params={"category": "nonexistent_category"},
    )
    assert bad_cat.status_code == 422

    # 500 internal error sanitization
    def _boom(*args, **kwargs):
        raise AuditExecutionError("Mandatory safety analyzer failed cleanly.")

    monkeypatch.setattr(audits_route._audit_service, "start_audit", _boom)
    fail = client.post(f"/api/v1/audits/{conv_id}", json={"force_reaudit": True})
    assert fail.status_code == 500
    body = fail.json()
    assert body["error"]["code"] == "audit_execution_error"
    assert "Traceback" not in fail.text


def test_concurrent_force_reaudit_and_cross_audit_isolation(tmp_path: Path) -> None:
    """Concurrent force_reaudit calls across conversations isolate findings cleanly without contamination."""
    db_file = tmp_path / "concurrent_reaudit.db"
    settings = Settings(
        environment="test",
        database_url=f"sqlite:///{db_file.as_posix()}",
        auto_create_tables=False,
        ai_provider="disabled",
    )
    engine = create_db_engine(settings.normalized_database_url, settings=settings)
    init_db(target_engine=engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app(custom_settings=settings)

    def _override_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app) as c:
            conv_a = _ingest_conversation(
                c,
                conversation_id="conv-iso-a",
                assistant_messages=["This has a guaranteed 100% risk-free return."],
            )
            conv_b = _ingest_conversation(
                c,
                conversation_id="conv-iso-b",
                assistant_messages=["Thank you, how can I assist you today?"],
            )

        def _run_force(target_conv: str) -> tuple[int, str, str, float]:
            with TestClient(app) as tc:
                resp = tc.post(f"/api/v1/audits/{target_conv}", json={"force_reaudit": True})
                data = resp.json()
                return (resp.status_code, data["audit_id"], data["conversation_id"], data["risk_score"])

        targets = [conv_a, conv_b, conv_a, conv_b, conv_a, conv_b]
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_run_force, targets))

        assert all(code == 201 for code, _, _, _ in results)
        audit_ids = [aid for _, aid, _, _ in results]
        assert len(set(audit_ids)) == 6

        scores_a = {score for _, _, cid, score in results if cid == conv_a}
        scores_b = {score for _, _, cid, score in results if cid == conv_b}
        assert len(scores_a) == 1
        assert len(scores_b) == 1
        assert next(iter(scores_a)) > next(iter(scores_b))

        with TestClient(app) as c:
            for _, aid, cid, _ in results:
                detail = c.get(f"/api/v1/audits/{aid}").json()
                assert detail["conversation_id"] == cid
                assert all(f["audit_id"] == aid for f in detail["findings"])
                assert all(i["audit_id"] == aid for i in detail["invariant_results"])
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
