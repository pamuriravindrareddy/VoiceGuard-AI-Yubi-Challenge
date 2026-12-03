r"""Single-command Phase 11 benchmark runner for VoiceGuard-AI.

Usage:
  .\.venv\Scripts\python.exe scripts\run_benchmarks.py
  .\.venv\Scripts\python.exe scripts\run_benchmarks.py --quick
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from pathlib import Path
import sys

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from benchmarks.benchmark_analyzers import run_analyzer_microbenchmarks
from benchmarks.benchmark_api import run_api_benchmarks
from benchmarks.benchmark_audit import run_e2e_audit_benchmarks
from benchmarks.benchmark_concurrency import run_concurrency_benchmarks
from benchmarks.benchmark_ingestion import run_ingestion_benchmarks
from benchmarks.benchmark_memory import run_memory_benchmarks
from benchmarks.config import QUICK_CONFIG, BenchmarkConfig
from benchmarks.metrics import collect_environment_profile
from benchmarks.report_generator import write_report_files


def main() -> int:
    parser = argparse.ArgumentParser(description="Run VoiceGuard-AI Phase 11 performance benchmarks.")
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run smaller iteration counts for quick local smoke verification.",
    )
    parser.add_argument(
        "--skip-concurrency",
        action="store_true",
        help="Skip multi-client concurrency benchmark.",
    )
    parser.add_argument(
        "--compare-baseline",
        default="",
        help="Optional path to baseline JSON snapshot to generate a Before/After table.",
    )
    args = parser.parse_args()

    cfg = QUICK_CONFIG if args.quick else BenchmarkConfig()
    print(f"[benchmark] Starting Phase 11 suite (profile={cfg.profile_name})...")

    env_profile = collect_environment_profile()
    print(
        f"[benchmark] Environment: {env_profile['environment_classification']} | "
        f"CPUs={env_profile['logical_cpu_count']} | RAM={env_profile['total_ram_mb']} MB"
    )

    print("[1/6] Running analyzer microbenchmarks...")
    micro = run_analyzer_microbenchmarks(cfg)

    print("[2/6] Running ingestion & validation microbenchmarks...")
    ingestion = run_ingestion_benchmarks(cfg)

    print("[3/6] Running end-to-end AuditService benchmarks...")
    e2e = run_e2e_audit_benchmarks(cfg)

    print("[4/6] Running live FastAPI/Uvicorn HTTP API latency benchmarks...")
    api = run_api_benchmarks(cfg)

    if args.skip_concurrency:
        conc = {
            "execution_model": "Skipped via flag",
            "multi_process_tested": False,
            "server_rss_start_mb": None,
            "server_rss_end_mb": None,
            "concurrent_ingestion": [],
            "concurrent_audits": [],
            "same_conversation_idempotency_storm": {
                "concurrent_clients": 0,
                "http_201_created": 0,
                "http_200_replayed": 0,
                "unique_audit_ids_returned": 0,
                "persisted_db_audits_for_conversation": 0,
                "duplicate_audit_records_created": 0,
            },
        }
    else:
        print("[5/6] Running concurrency & burst load benchmarks (1, 2, 4, 8, 12 workers)...")
        conc = run_concurrency_benchmarks(cfg)

    print("[6/6] Running memory profiling...")
    mem = run_memory_benchmarks(cfg)

    # Empirical bottleneck summary computed from measured results
    notes: list[str] = []
    if e2e:
        slowest_e2e = max(e2e, key=lambda r: r["avg_ms"])
        stages = slowest_e2e["stage_avg_ms"]
        top_stage = max(stages.items(), key=lambda kv: kv[1])
        notes.append(
            f"Slowest E2E scenario was `{slowest_e2e['scenario']}` at {slowest_e2e['avg_ms']:.2f} ms avg; "
            f"largest stage contributor was `{top_stage[0]}` ({top_stage[1]:.2f} ms)."
        )
    p500 = micro["policy_engine"][-1]
    pr500 = [r for r in micro["privacy_analyzer"] if r["messages"] == 500 and r["variant"] == "privacy_sensitive"]
    if pr500:
        notes.append(
            f"At 500 messages: PolicyEngine averaged {p500['avg_ms']:.2f} ms vs PrivacyAnalyzer (sensitive) at {pr500[0]['avg_ms']:.2f} ms."
        )
    if conc["concurrent_audits"]:
        peak_row = max(conc["concurrent_audits"], key=lambda r: r["throughput_rps"])
        notes.append(
            f"Peak single-process SQLite concurrent audit throughput reached {peak_row['throughput_rps']:.2f} req/s at {peak_row['concurrency']} worker(s) "
            f"(DB lock errors: {sum(r['db_lock_errors'] for r in conc['concurrent_audits'])})."
        )

    results = {
        "environment": env_profile,
        "config": asdict(cfg),
        "microbenchmarks": micro,
        "ingestion_benchmarks": ingestion,
        "e2e_audit_benchmarks": e2e,
        "api_benchmarks": api,
        "concurrency_benchmarks": conc,
        "memory_benchmarks": mem,
        "bottleneck_notes": notes,
    }

    comparison_payload = None
    if args.compare_baseline:
        import json

        base_path = Path(args.compare_baseline)
        if not base_path.is_absolute():
            base_path = _PROJECT_ROOT / base_path
        if base_path.exists():
            base = json.loads(base_path.read_text(encoding="utf-8"))
            rows = []

            def _add_cmp(label: str, before_val: float, after_val: float, unit: str, higher_better: bool = False) -> None:
                if before_val <= 0:
                    return
                pct = ((after_val - before_val) / before_val) * 100.0
                sign = "+" if pct >= 0 else ""
                direction = "faster" if ((after_val > before_val) == higher_better) else "slower"
                rows.append(
                    {
                        "metric": label,
                        "before": f"{before_val:.2f} {unit}",
                        "after": f"{after_val:.2f} {unit}",
                        "delta": f"{sign}{pct:.1f}% ({direction})",
                    }
                )

            base_r500 = next((r for r in base["microbenchmarks"]["risk_scoring_engine"] if r["input_findings"] == 500), None)
            after_r500 = next((r for r in micro["risk_scoring_engine"] if r["input_findings"] == 500), None)
            if base_r500 and after_r500:
                _add_cmp("RiskScoringEngine (500 findings avg)", base_r500["avg_ms"], after_r500["avg_ms"], "ms")

            base_pol500 = next((r for r in base["microbenchmarks"]["policy_engine"] if r["messages"] == 500), None)
            after_pol500 = next((r for r in micro["policy_engine"] if r["messages"] == 500), None)
            if base_pol500 and after_pol500:
                _add_cmp("PolicyEngine (500 messages avg)", base_pol500["avg_ms"], after_pol500["avg_ms"], "ms")

            base_e2e100 = next((r for r in base["e2e_audit_benchmarks"] if r["scenario"] == "large_100_messages"), None)
            after_e2e100 = next((r for r in e2e if r["scenario"] == "large_100_messages"), None)
            if base_e2e100 and after_e2e100:
                _add_cmp("E2E Audit (100 msgs avg)", base_e2e100["avg_ms"], after_e2e100["avg_ms"], "ms")

            for workers in (4, 8, 12):
                bc = next((r for r in base["concurrency_benchmarks"]["concurrent_audits"] if r["concurrency"] == workers), None)
                ac = next((r for r in conc.get("concurrent_audits", []) if r["concurrency"] == workers), None)
                if bc and ac:
                    _add_cmp(f"Concurrent Audits ({workers} clients)", bc["throughput_rps"], ac["throughput_rps"], "req/s", higher_better=True)

            if rows:
                comparison_payload = {"rows": rows}

    output_dir = _PROJECT_ROOT / "benchmarks" / "results"
    json_path, md_path = write_report_files(results, output_dir=output_dir, comparison=comparison_payload)
    print(f"[benchmark] Saved JSON telemetry: {json_path}")
    print(f"[benchmark] Generated report: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
