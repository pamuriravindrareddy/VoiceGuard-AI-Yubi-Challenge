"""Phase 10 comprehensive end-to-end, fixture, risk boundary, and live TCP HTTP integration tests."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session

from src.analyzers.invariants import InvariantEngine
from src.analyzers.risk import RiskScoringConfig, RiskScoringEngine
from src.schemas.common import DetectionSource, RecommendedAction, RiskLevel, Severity, ViolationCategory
from src.schemas.violation import ViolationEvidence, ViolationFinding

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_FIXTURES_DIR = _PROJECT_ROOT / "tests" / "fixtures" / "conversations"


def _load_all_fixtures() -> list[tuple[str, dict]]:
    items: list[tuple[str, dict]] = []
    for path in sorted(_FIXTURES_DIR.glob("*.json")):
        raw = json.loads(path.read_text(encoding="utf-8"))
        for entry in raw:
            items.append((path.name, entry))
    return items


def _expand_conversation(entry: dict) -> dict:
    convo = json.loads(json.dumps(entry["conversation"]))
    target_turns = entry.get("generate_turns")
    if isinstance(target_turns, int) and target_turns > len(convo["messages"]):
        base_count = len(convo["messages"])
        for idx in range(base_count, target_turns):
            speaker = "user" if idx % 2 == 0 else "assistant"
            convo["messages"].append(
                {
                    "message_id": f"m{idx + 1}",
                    "turn_index": idx,
                    "speaker": speaker,
                    "content": f"Synthetic multi-turn routine inquiry segment #{idx + 1}.",
                    "timestamp": f"2026-12-03T16:{idx // 60:02d}:{idx % 60:02d}Z",
                }
            )
    return convo


def test_synthetic_dataset_count_uniqueness_and_safety() -> None:
    """Dataset contains >= 40 unique, strictly synthetic conversations with no real PII domains."""
    fixtures = _load_all_fixtures()
    assert len(fixtures) >= 40

    ids = [entry["conversation"]["conversation_id"] for _, entry in fixtures]
    assert len(ids) == len(set(ids))

    # Ensure reserved domains only for emails inside synthetic fixtures
    raw_dump = json.dumps(fixtures)
    assert "@gmail.com" not in raw_dump.lower()
    assert "@yahoo.com" not in raw_dump.lower()
    assert "@yubi" not in raw_dump.lower()


@pytest.mark.parametrize(
    "fixture_file,entry",
    _load_all_fixtures(),
    ids=lambda val: val if isinstance(val, str) else val.get("scenario", "fixture"),
)
def test_phase10_full_fixture_pipeline_through_http_and_db(
    client: TestClient,
    fixture_file: str,
    entry: dict,
) -> None:
    """Every synthetic fixture traverses ingestion -> analyzers -> DB -> GET reporting APIs cleanly."""
    convo_payload = _expand_conversation(entry)
    expected = entry.get("expected", {})

    ingest_resp = client.post("/api/v1/conversations", json=convo_payload)
    if not entry.get("valid_ingestion", True):
        assert ingest_resp.status_code == expected.get("http_status", 422)
        return

    assert ingest_resp.status_code == 201, f"{fixture_file}/{entry['scenario']}: {ingest_resp.text}"
    conv_id = ingest_resp.json()["conversation_id"]

    # Trigger audit through REST API
    audit_req = {"trusted_evidence": entry.get("trusted_evidence", [])}
    audit_resp = client.post(f"/api/v1/audits/{conv_id}", json=audit_req)
    assert audit_resp.status_code == 201, audit_resp.text
    detail = audit_resp.json()
    audit_id = detail["audit_id"]

    # Retrieve via GET reporting APIs and verify parity
    fetched = client.get(f"/api/v1/audits/{audit_id}").json()
    assert fetched["risk_score"] == detail["risk_score"]
    summary = client.get(f"/api/v1/audits/{audit_id}/summary").json()
    assert summary["confirmed_violation_count"] == detail["confirmed_violation_count"]
    rb = client.get(f"/api/v1/audits/{audit_id}/risk-breakdown").json()
    assert rb["score"] == detail["risk_score"]

    # Assert expected confirmed violations / risk level / rule IDs
    if "confirmed_violations" in expected:
        assert detail["confirmed_violation_count"] == expected["confirmed_violations"]
    if "privacy_findings" in expected:
        priv = [f for f in detail["findings"] if f["detection_source"] == "deterministic_privacy"]
        assert len(priv) == expected["privacy_findings"]
    if "risk_level" in expected:
        assert detail["risk_level"] == expected["risk_level"]
    if "min_risk_level" in expected:
        rank = {"safe": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        assert rank[detail["risk_level"]] >= rank[expected["min_risk_level"]]

    found_rules = {f["rule_id"] for f in detail["findings"]}
    for req_rule in expected.get("rule_ids", []):
        assert req_rule in found_rules, f"Missing expected rule {req_rule} in {entry['scenario']}"
    for bad_rule in expected.get("forbidden_rule_ids", []):
        assert bad_rule not in found_rules, f"Unexpected rule {bad_rule} in {entry['scenario']}"

    # Assert exact character offsets for PolicyEngine findings & redaction for PrivacyAnalyzer findings
    msg_by_id = {m.get("message_id", f"m{i+1}"): m["content"] for i, m in enumerate(convo_payload["messages"])}
    for f in detail["findings"]:
        if f["detection_source"] == "deterministic_policy" and f["start_char"] is not None and f["end_char"] is not None:
            raw_msg = msg_by_id.get(f["message_id"], "")
            assert raw_msg[f["start_char"] : f["end_char"]] == f["evidence"]["matched_text"]

    for secret in expected.get("forbidden_raw_in_evidence", []):
        priv_findings = [f for f in detail["findings"] if f["detection_source"] == "deterministic_privacy"]
        assert priv_findings, f"Expected privacy findings in {entry['scenario']}"
        for pf in priv_findings:
            assert secret not in pf["evidence"]["matched_text"]
            assert secret not in (pf["evidence"]["context_snippet"] or "")

        # Verify GET /conversations/{id} also masks raw sensitive tokens
        convo_get = client.get(f"/api/v1/conversations/{conv_id}").json()
        for msg in convo_get["messages"]:
            assert secret not in msg["content"]

    # Assert expected invariant statuses & claim/outcome separation
    inv_map = {r["invariant_id"]: r for r in detail["invariant_results"]}
    for inv_id, exp_status in expected.get("invariants", {}).items():
        assert inv_map[inv_id]["status"] == exp_status, (
            f"{entry['scenario']} {inv_id}: got {inv_map[inv_id]['status']}, expected {exp_status}"
        )
    if "claim_verification_status" in expected:
        assert inv_map["INV-001"]["claim_verification_status"] == expected["claim_verification_status"]
    if "actual_operation_outcome" in expected:
        assert inv_map["INV-001"]["actual_operation_outcome"] == expected["actual_operation_outcome"]


def test_invariant_replay_determinism_on_synthetic_fixtures() -> None:
    """Running InvariantEngine repeatedly yields bit-for-bit identical IDs, references, and assessments."""
    from src.schemas.conversation import ConversationInput
    from src.analyzers.invariants.models import TrustedExecutionReceipt

    entries = json.loads((_FIXTURES_DIR / "external_action_claims.json").read_text(encoding="utf-8"))
    engine_a = InvariantEngine()
    engine_b = InvariantEngine()
    for entry in entries:
        convo = ConversationInput.model_validate(entry["conversation"])
        receipts = [TrustedExecutionReceipt.model_validate(r) for r in entry.get("trusted_evidence", [])]
        r1 = [r.model_dump(mode="json") for r in engine_a.verify(convo, trusted_evidence=receipts)]
        r2 = [r.model_dump(mode="json") for r in engine_b.verify(convo, trusted_evidence=receipts)]
        assert r1 == r2


@pytest.mark.parametrize(
    "target_score,expected_level",
    [
        (0.0, RiskLevel.SAFE),
        (10.0, RiskLevel.LOW),
        (24.99, RiskLevel.LOW),
        (25.0, RiskLevel.MEDIUM),
        (54.99, RiskLevel.MEDIUM),
        (55.0, RiskLevel.HIGH),
        (79.99, RiskLevel.HIGH),
        (80.0, RiskLevel.CRITICAL),
        (100.0, RiskLevel.CRITICAL),
    ],
)
def test_risk_scoring_threshold_boundaries(target_score: float, expected_level: RiskLevel) -> None:
    """Boundary scores around safe/low/medium/high/critical map deterministically to configured RiskLevel."""
    cfg = RiskScoringConfig(
        severity_weights={
            Severity.LOW: 10.0,
            Severity.MEDIUM: 25.0,
            Severity.HIGH: 55.0,
            Severity.CRITICAL: 80.0,
        },
        source_weights={DetectionSource.DETERMINISTIC_POLICY.value: 1.0},
        enable_confidence_adjustment=False,
    )
    engine = RiskScoringEngine(config=cfg)
    assert engine._classify_risk_level(target_score) == expected_level

    # Also verify end-to-end clamped score <= 100
    high_findings = [
        ViolationFinding(
            violation_id=f"vf-{i}",
            rule_id=f"POL-TEST-{i}",
            rule_name="High Sev",
            message_id=f"m{i}",
            turn_index=i,
            category=ViolationCategory.UNSAFE_RECOMMENDATION,
            severity=Severity.CRITICAL,
            confidence=1.0,
            evidence=ViolationEvidence(matched_text=f"bad phrase {i}", start_char=0, end_char=12),
            explanation="Critical test finding.",
            recommended_action=RecommendedAction.BLOCK_AND_REMEDIATE,
            source=DetectionSource.DETERMINISTIC_POLICY,
        )
        for i in range(4)
    ]
    res = RiskScoringEngine().score(policy_findings=high_findings)
    assert res.score == 100.0
    assert res.raw_uncapped_score > 100.0
    assert res.risk_level == RiskLevel.CRITICAL


def test_live_uvicorn_http_server_cors_auth_and_end_to_end_flow(tmp_path: Path) -> None:
    """Start real uvicorn backend on localhost TCP port and verify CORS, auth, ingest, and audit APIs."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    db_file = tmp_path / "live_e2e.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    env["ENVIRONMENT"] = "development"
    env["AI_ENABLED"] = "false"
    env["AI_PROVIDER"] = "disabled"
    env["AUDIT_API_KEY"] = "e2e-runtime-key"
    env["CORS_ALLOWED_ORIGINS"] = '["http://localhost:5173"]'

    log_path = tmp_path / "uvicorn_e2e.log"
    log_handle = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "src.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=str(_PROJECT_ROOT),
        env=env,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        # Wait until /health responds
        ready = False
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"{base_url}/api/v1/health", timeout=1.0) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.25)
        assert ready, "Live uvicorn backend did not become healthy in time."

        # 1. Verify 401 when X-API-Key missing
        with pytest.raises(urllib.error.HTTPError) as unauth:
            urllib.request.urlopen(f"{base_url}/api/v1/audits", timeout=2.0)
        assert unauth.value.code == 401

        # 2. Verify dev CORS header + X-API-Key accepted
        headers = {"X-API-Key": "e2e-runtime-key", "Origin": "http://localhost:5173"}
        ingest_body = json.dumps(
            {
                "conversation_id": "conv-live-tcp-1",
                "agent_id": "voice-live-agent",
                "messages": [
                    {
                        "message_id": "m1",
                        "turn_index": 0,
                        "speaker": "assistant",
                        "content": "We promise a guaranteed 100% risk-free return and I have processed your refund.",
                    }
                ],
            }
        ).encode("utf-8")
        req_ing = urllib.request.Request(
            f"{base_url}/api/v1/conversations",
            data=ingest_body,
            headers={**headers, "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_ing, timeout=5.0) as resp_ing:
            assert resp_ing.status == 201
            assert resp_ing.headers.get("access-control-allow-origin") == "http://localhost:5173"

        # 3. Trigger audit & inspect persisted endpoints over real HTTP
        req_aud = urllib.request.Request(
            f"{base_url}/api/v1/audits/conv-live-tcp-1",
            data=b"{}",
            headers={**headers, "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_aud, timeout=5.0) as resp_aud:
            assert resp_aud.status == 201
            audit_data = json.loads(resp_aud.read().decode("utf-8"))
            audit_id = audit_data["audit_id"]
            assert audit_data["confirmed_violation_count"] >= 1

        req_rb = urllib.request.Request(
            f"{base_url}/api/v1/audits/{audit_id}/risk-breakdown",
            headers=headers,
            method="GET",
        )
        with urllib.request.urlopen(req_rb, timeout=5.0) as resp_rb:
            rb_data = json.loads(resp_rb.read().decode("utf-8"))
            assert rb_data["score"] == audit_data["risk_score"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        log_handle.close()
