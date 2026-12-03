"""Independent microbenchmarks for Policy, Privacy, Invariant, and Risk engines."""

from __future__ import annotations

from typing import Any

from benchmarks.config import BenchmarkConfig
from benchmarks.dataset_generator import (
    build_invariant_workload,
    build_policy_mixed_conversation,
    build_privacy_sensitive_conversation,
    build_safe_conversation,
    build_synthetic_findings,
)
from benchmarks.metrics import measure_callable
from src.analyzers.invariants import InvariantEngine
from src.analyzers.policy import PolicyEngine
from src.analyzers.privacy import PrivacyAnalyzer
from src.analyzers.risk import RiskScoringEngine


def run_analyzer_microbenchmarks(config: BenchmarkConfig) -> dict[str, Any]:
    """Benchmark each deterministic analyzer in isolation with warmups."""
    policy_engine = PolicyEngine()
    privacy_analyzer = PrivacyAnalyzer()
    invariant_engine = InvariantEngine()
    risk_engine = RiskScoringEngine()

    policy_results: list[dict[str, Any]] = []
    for size in config.conversation_sizes:
        iters = config.large_micro_iterations if size >= 500 else config.micro_iterations
        convo = build_policy_mixed_conversation(size)
        stats = measure_callable(
            f"policy_mixed_{size}_msgs",
            lambda c=convo: policy_engine.analyze(c),
            warmup=config.micro_warmup,
            iterations=iters,
        )
        findings_count = len(policy_engine.analyze(convo))
        policy_results.append({"messages": size, "findings_detected": findings_count, **stats.to_dict()})

    privacy_results: list[dict[str, Any]] = []
    for size in config.conversation_sizes:
        iters = config.large_micro_iterations if size >= 500 else config.micro_iterations
        safe_convo = build_safe_conversation(size, conversation_id=f"bench-priv-safe-{size}")
        sens_convo = build_privacy_sensitive_conversation(size)

        safe_stats = measure_callable(
            f"privacy_safe_{size}_msgs",
            lambda c=safe_convo: privacy_analyzer.analyze(c),
            warmup=config.micro_warmup,
            iterations=iters,
        )
        sens_stats = measure_callable(
            f"privacy_sensitive_{size}_msgs",
            lambda c=sens_convo: privacy_analyzer.analyze(c),
            warmup=config.micro_warmup,
            iterations=iters,
        )
        privacy_results.append(
            {
                "messages": size,
                "variant": "safe",
                "findings_detected": len(privacy_analyzer.analyze(safe_convo)),
                **safe_stats.to_dict(),
            }
        )
        privacy_results.append(
            {
                "messages": size,
                "variant": "privacy_sensitive",
                "findings_detected": len(privacy_analyzer.analyze(sens_convo)),
                **sens_stats.to_dict(),
            }
        )

    invariant_scenarios = [
        ("small_sequence", 6, "small"),
        ("medium_sequence", 25, "medium"),
        ("large_sequence", 100, "large"),
        ("matched_receipt", 10, "matched_receipt"),
        ("conflicting_receipts", 10, "conflicting_receipts"),
        ("timestamp_ordering_inversion", 25, "timestamp_inversion"),
    ]
    invariant_results: list[dict[str, Any]] = []
    for label, msg_count, mode in invariant_scenarios:
        convo, receipts = build_invariant_workload(mode, msg_count)
        iters = config.large_micro_iterations if msg_count >= 100 else config.micro_iterations
        stats = measure_callable(
            f"invariant_{label}",
            lambda c=convo, r=receipts: invariant_engine.verify(c, trusted_evidence=r),
            warmup=config.micro_warmup,
            iterations=iters,
        )
        sample_res = invariant_engine.verify(convo, trusted_evidence=receipts)
        statuses = {r.invariant_id: r.status.value for r in sample_res}
        invariant_results.append(
            {
                "scenario": label,
                "messages": msg_count,
                "receipts": len(receipts),
                "statuses": statuses,
                **stats.to_dict(),
            }
        )

    risk_results: list[dict[str, Any]] = []
    for finding_count in config.risk_finding_sizes:
        findings = build_synthetic_findings(finding_count)
        iters = config.large_micro_iterations if finding_count >= 500 else config.micro_iterations
        stats = measure_callable(
            f"risk_{finding_count}_findings",
            lambda fl=findings: risk_engine.score(policy_findings=fl),
            warmup=config.micro_warmup,
            iterations=iters,
        )
        scored = risk_engine.score(policy_findings=findings)
        risk_results.append(
            {
                "input_findings": finding_count,
                "confirmed_violations": scored.confirmed_violation_count,
                "deduplicated": scored.deduplicated_duplicate_count,
                "score": scored.score,
                "risk_level": scored.risk_level.value,
                **stats.to_dict(),
            }
        )

    return {
        "policy_engine": policy_results,
        "privacy_analyzer": privacy_results,
        "invariant_engine": invariant_results,
        "risk_scoring_engine": risk_results,
    }
