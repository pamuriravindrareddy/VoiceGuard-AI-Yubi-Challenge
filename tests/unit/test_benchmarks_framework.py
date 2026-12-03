"""Smoke and equivalence tests for Phase 11 benchmark framework and optimizations."""

from pathlib import Path

from benchmarks.dataset_generator import (
    build_policy_mixed_conversation,
    build_privacy_sensitive_conversation,
    build_safe_conversation,
    build_synthetic_findings,
)
from benchmarks.metrics import collect_environment_profile, get_process_memory_mb, summarize_samples
from benchmarks.report_generator import write_report_files
from src.analyzers.risk import RiskScoringEngine
from src.schemas.common import DetectionSource, RecommendedAction, Severity, ViolationCategory
from src.schemas.violation import ViolationEvidence, ViolationFinding


def test_environment_profile_and_rss_telemetry() -> None:
    profile = collect_environment_profile()
    assert profile["logical_cpu_count"] >= 1
    assert profile["dependencies"]["fastapi"]
    rss, peak = get_process_memory_mb()
    assert rss is not None and rss > 0
    assert peak is not None and peak >= rss


def test_percentile_guards_for_small_sample_sizes() -> None:
    small = summarize_samples("tiny", [1.0, 2.0, 3.0], [0.5, 0.5, 0.5], warmup_iterations=1)
    assert small.p95_ms is None
    assert small.p99_ms is None

    large = summarize_samples("twenty", [float(i) for i in range(1, 21)], [0.5] * 20, warmup_iterations=1)
    assert large.p95_ms is not None
    assert large.p99_ms is not None


def test_dataset_generators_produce_valid_synthetic_workloads() -> None:
    assert len(build_safe_conversation(25).messages) == 25
    assert len(build_policy_mixed_conversation(25).messages) == 25
    assert len(build_privacy_sensitive_conversation(25).messages) == 25
    assert len(build_synthetic_findings(50)) == 50


def test_indexed_risk_deduplication_preserves_multi_span_priority() -> None:
    """Indexed deduplication selects identical overlapping primary finding as linear priority order."""
    f_high = ViolationFinding(
        violation_id="f-1-high",
        rule_id="POL-SAFE-001",
        rule_name="High",
        message_id="m1",
        turn_index=0,
        category=ViolationCategory.PRIVACY_LEAK,
        severity=Severity.CRITICAL,
        confidence=0.95,
        evidence=ViolationEvidence(matched_text="secret value", start_char=10, end_char=22),
        explanation="Primary high finding.",
        recommended_action=RecommendedAction.BLOCK_AND_REMEDIATE,
        source=DetectionSource.DETERMINISTIC_PRIVACY,
    )
    f_dup = ViolationFinding(
        violation_id="f-2-dup",
        rule_id="POL-PRIV-001",
        rule_name="Secondary",
        message_id="m1",
        turn_index=0,
        category=ViolationCategory.CONFIDENTIAL_DISCLOSURE,
        severity=Severity.HIGH,
        confidence=0.90,
        evidence=ViolationEvidence(matched_text="secret value", start_char=10, end_char=22),
        explanation="Overlapping finding in same privacy domain.",
        recommended_action=RecommendedAction.ESCALATE,
        source=DetectionSource.DETERMINISTIC_POLICY,
    )
    res = RiskScoringEngine().score(policy_findings=[f_dup], privacy_findings=[f_high])
    assert res.confirmed_violation_count == 1
    assert res.deduplicated_duplicate_count == 1
    assert res.contributing_finding_ids == ["f-1-high"]
    assert res.deduplicated_finding_ids == ["f-2-dup"]


def test_report_generator_writes_markdown_and_json_cleanly(tmp_path: Path) -> None:
    profile = collect_environment_profile()
    sample = summarize_samples("s", [1.0] * 20, [0.5] * 20, warmup_iterations=1).to_dict()
    dummy = {
        "environment": profile,
        "config": {
            "profile_name": "test",
            "micro_warmup": 1,
            "micro_iterations": 20,
            "large_micro_iterations": 20,
            "e2e_warmup": 1,
            "e2e_iterations": 20,
            "api_warmup": 1,
            "api_iterations": 20,
            "concurrency_levels": [1],
            "concurrency_requests_per_level": 1,
        },
        "microbenchmarks": {
            "policy_engine": [{"messages": 5, "findings_detected": 0, **sample}],
            "privacy_analyzer": [{"messages": 5, "variant": "safe", "findings_detected": 0, **sample}],
            "invariant_engine": [{"scenario": "small", "messages": 5, "receipts": 0, **sample}],
            "risk_scoring_engine": [{"input_findings": 1, "confirmed_violations": 1, "deduplicated": 0, "score": 8.5, **sample}],
        },
        "ingestion_benchmarks": [{"messages": 5, "validation": sample, "normalization_hash": sample, "full_ingest_persist": sample}],
        "e2e_audit_benchmarks": [{
            "scenario": "safe_conversation",
            "messages": 5,
            "findings": 0,
            "risk_score": 0.0,
            "stage_avg_ms": {"policy_ms": 0.5, "privacy_ms": 0.5, "invariants_ms": 0.5, "risk_scoring_ms": 0.1, "db_persistence_and_orchestration_ms": 1.0},
            **sample,
        }],
        "api_benchmarks": [{
            "endpoint": "GET /health",
            "request_count": 20,
            "successful_requests": 20,
            "failed_requests": 0,
            "requests_per_sec": 100.0,
            **sample,
        }],
        "concurrency_benchmarks": {
            "concurrent_ingestion": [{"concurrency": 1, "total_requests": 1, "successful_requests": 1, "failed_requests": 0, "db_lock_errors": 0, "throughput_rps": 10.0, **sample}],
            "concurrent_audits": [{"concurrency": 1, "total_requests": 1, "successful_requests": 1, "failed_requests": 0, "db_lock_errors": 0, "throughput_rps": 10.0, **sample}],
            "same_conversation_idempotency_storm": {"http_201_created": 1, "http_200_replayed": 0, "unique_audit_ids_returned": 1, "persisted_db_audits_for_conversation": 1, "duplicate_audit_records_created": 0},
        },
        "memory_benchmarks": {
            "baseline_rss_mb": 50.0,
            "startup": {"traced_retained_delta_kb": 10.0, "traced_peak_kb": 20.0, "rss_after_mb": 51.0},
            "small_audit_5_msgs": {"traced_retained_delta_kb": 5.0, "traced_peak_kb": 10.0, "rss_after_mb": 52.0},
            "large_audit_100_msgs": {"traced_retained_delta_kb": 15.0, "traced_peak_kb": 30.0, "rss_after_mb": 53.0},
            "repeated_audits": {"iterations": 10, "traced_delta_post_gc_kb": 2.0, "retained_per_audit_kb": 0.2, "traced_peak_kb": 40.0, "rss_after_mb": 53.5, "rss_delta_mb": 0.5},
            "concurrent_8_threads_16_audits": {"traced_retained_delta_kb": 20.0, "traced_peak_kb": 60.0, "rss_after_mb": 55.0},
        },
        "bottleneck_notes": ["Test note"],
    }
    json_p, md_p = write_report_files(dummy, output_dir=tmp_path)
    assert json_p.exists() and md_p.exists()
    assert "Phase 11 Performance Benchmark Report" in md_p.read_text(encoding="utf-8")
