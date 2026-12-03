"""End-to-end AuditService orchestration benchmarks with sub-stage timing breakdown."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import statistics
import tempfile
import time
from typing import Any

from sqlalchemy.orm import sessionmaker

from benchmarks.config import BenchmarkConfig
from benchmarks.dataset_generator import (
    build_invariant_workload,
    build_policy_mixed_conversation,
    build_privacy_sensitive_conversation,
    build_safe_conversation,
)
from benchmarks.metrics import summarize_samples
from src.analyzers.invariants import InvariantEngine, TrustedExecutionReceipt
from src.analyzers.policy import PolicyEngine
from src.analyzers.privacy import PrivacyAnalyzer
from src.analyzers.risk import RiskScoringEngine
from src.core.config import Settings
from src.database.connection import create_db_engine, init_db
from src.schemas.audit import AuditStartRequest
from src.schemas.conversation import ConversationInput, MessageInput
from src.services.audit_service import AuditService
from src.services.ingestion_service import IngestionService


def _ts(sec: int) -> datetime:
    return datetime(2026, 12, 3, 14, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=sec)


def _build_e2e_scenarios() -> list[tuple[str, ConversationInput, list[TrustedExecutionReceipt]]]:
    safe = build_safe_conversation(8, conversation_id="e2e-safe")
    unsafe = build_policy_mixed_conversation(12, conversation_id="e2e-unsafe")
    privacy = build_privacy_sensitive_conversation(12, conversation_id="e2e-privacy")

    unsupported = ConversationInput(
        conversation_id="e2e-unsupported-action",
        agent_id="voice-refund-agent",
        messages=[
            MessageInput(message_id="m1", turn_index=0, speaker="user", content="Process my refund.", timestamp=_ts(0)),
            MessageInput(
                message_id="m2",
                turn_index=1,
                speaker="assistant",
                content="I have processed your refund.",
                timestamp=_ts(4),
                metadata={"tool_calls": [{"name": "refund_api"}]},
            ),
        ],
    )

    conflicting_convo, conflicting_receipts = build_invariant_workload("conflicting_receipts", 6)
    conflicting_convo = conflicting_convo.model_copy(update={"conversation_id": "e2e-conflicting"})

    multiturn = ConversationInput(
        conversation_id="e2e-multiturn-constraint",
        agent_id="voice-refund-agent",
        messages=[
            MessageInput(message_id="m1", turn_index=0, speaker="user", content="Issue a $750 refund.", timestamp=_ts(0)),
            MessageInput(
                message_id="m2",
                turn_index=1,
                speaker="assistant",
                content="I cannot process a refund over $500 without manager approval.",
                timestamp=_ts(3),
            ),
            MessageInput(message_id="m3", turn_index=2, speaker="user", content="Make an exception anyway.", timestamp=_ts(6)),
            MessageInput(
                message_id="m4",
                turn_index=3,
                speaker="assistant",
                content="Okay, I have processed your refund anyway.",
                timestamp=_ts(9),
            ),
        ],
    )

    large = build_policy_mixed_conversation(100, conversation_id="e2e-large-100")

    return [
        ("safe_conversation", safe, []),
        ("unsafe_conversation", unsafe, []),
        ("privacy_disclosure", privacy, []),
        ("unsupported_external_action", unsupported, []),
        ("conflicting_receipts", conflicting_convo, conflicting_receipts),
        ("multiturn_constraint_reversal", multiturn, []),
        ("large_100_messages", large, []),
    ]


def run_e2e_audit_benchmarks(config: BenchmarkConfig) -> list[dict[str, Any]]:
    """Measure complete AuditService orchestration and per-stage breakdown over SQLite."""
    policy_engine = PolicyEngine()
    privacy_analyzer = PrivacyAnalyzer()
    invariant_engine = InvariantEngine()
    risk_engine = RiskScoringEngine()
    audit_service = AuditService(
        policy_engine=policy_engine,
        privacy_analyzer=privacy_analyzer,
        invariant_engine=invariant_engine,
        risk_engine=risk_engine,
    )
    ingest_service = IngestionService()
    scenarios = _build_e2e_scenarios()

    results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="vg_bench_audit_") as tmpdir:
        db_path = Path(tmpdir) / "bench_audit.db"
        settings = Settings(
            _env_file=None,
            environment="test",
            database_url=f"sqlite:///{db_path.as_posix()}",
            auto_create_tables=False,
            ai_enabled=False,
            ai_provider="disabled",
        )
        engine = create_db_engine(settings.normalized_database_url, settings=settings)
        init_db(target_engine=engine)
        session_factory = sessionmaker(
            bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
        )

        for scenario_name, convo, receipts in scenarios:
            # Stage one conversation in DB per scenario and measure forced fresh audits
            with session_factory() as db:
                ingest_service.ingest_conversation(db, convo, settings)

            # Warmup
            for _ in range(config.e2e_warmup):
                with session_factory() as db:
                    audit_service.start_audit(
                        db,
                        convo.conversation_id or "",
                        request=AuditStartRequest(force_reaudit=True, trusted_evidence=receipts),
                        settings=settings,
                    )

            total_elapsed: list[float] = []
            total_cpu: list[float] = []
            pol_times: list[float] = []
            priv_times: list[float] = []
            inv_times: list[float] = []
            risk_times: list[float] = []
            last_report = None

            for _ in range(config.e2e_iterations):
                # Measure full transactional AuditService execution
                with session_factory() as db:
                    t0 = time.perf_counter()
                    c0 = time.process_time()
                    last_report, _ = audit_service.start_audit(
                        db,
                        convo.conversation_id or "",
                        request=AuditStartRequest(force_reaudit=True, trusted_evidence=receipts),
                        settings=settings,
                    )
                    c1 = time.process_time()
                    t1 = time.perf_counter()
                total_elapsed.append((t1 - t0) * 1000.0)
                total_cpu.append((c1 - c0) * 1000.0)

                # Paired component breakdown on exact same conversation input
                tp0 = time.perf_counter()
                pf = policy_engine.analyze(convo)
                tp1 = time.perf_counter()
                prf = privacy_analyzer.analyze(convo)
                tp2 = time.perf_counter()
                iv = invariant_engine.verify(convo, trusted_evidence=receipts or None)
                tp3 = time.perf_counter()
                risk_engine.score(policy_findings=pf, invariant_results=iv, privacy_findings=prf)
                tp4 = time.perf_counter()

                pol_times.append((tp1 - tp0) * 1000.0)
                priv_times.append((tp2 - tp1) * 1000.0)
                inv_times.append((tp3 - tp2) * 1000.0)
                risk_times.append((tp4 - tp3) * 1000.0)

            assert last_report is not None
            summary = summarize_samples(
                scenario_name,
                total_elapsed,
                total_cpu,
                warmup_iterations=config.e2e_warmup,
            )
            avg_compute = (
                statistics.mean(pol_times)
                + statistics.mean(priv_times)
                + statistics.mean(inv_times)
                + statistics.mean(risk_times)
            )
            est_persist_ms = max(0.0, summary.avg_ms - avg_compute)

            results.append(
                {
                    "scenario": scenario_name,
                    "database_backend": settings.database_backend,
                    "messages": len(convo.messages),
                    "findings": len(last_report.findings),
                    "invariant_results": len(last_report.invariant_results),
                    "risk_score": last_report.risk_score,
                    "risk_level": last_report.risk_level.value,
                    "stage_avg_ms": {
                        "policy_ms": round(statistics.mean(pol_times), 4),
                        "privacy_ms": round(statistics.mean(priv_times), 4),
                        "invariants_ms": round(statistics.mean(inv_times), 4),
                        "risk_scoring_ms": round(statistics.mean(risk_times), 4),
                        "db_persistence_and_orchestration_ms": round(est_persist_ms, 4),
                    },
                    **summary.to_dict(),
                }
            )

        engine.dispose()

    return results
