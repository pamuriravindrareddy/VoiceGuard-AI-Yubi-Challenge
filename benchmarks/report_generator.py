"""Generate Markdown report (`phase11_benchmark_report.md`) strictly from measured JSON results."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def _fmt(val: float | int | None, suffix: str = "") -> str:
    if val is None:
        return "N/A (n<min)"
    if isinstance(val, float):
        return f"{val:.2f}{suffix}"
    return f"{val}{suffix}"


def _ascii_bar(value: float, max_val: float, width: int = 22) -> str:
    if max_val <= 0:
        return ""
    filled = max(1, round((value / max_val) * width)) if value > 0 else 0
    return "█" * filled


def build_benchmark_markdown(
    results: dict[str, Any],
    *,
    comparison: dict[str, Any] | None = None,
) -> str:
    env = results["environment"]
    cfg = results["config"]
    micro = results["microbenchmarks"]
    ingestion = results["ingestion_benchmarks"]
    e2e = results["e2e_audit_benchmarks"]
    api = results["api_benchmarks"]
    conc = results["concurrency_benchmarks"]
    mem = results["memory_benchmarks"]

    lines: list[str] = []
    lines.append("# VoiceGuard-AI — Phase 11 Performance Benchmark Report")
    lines.append("")
    lines.append("> [!IMPORTANT]")
    lines.append(
        "> Every numerical latency, throughput, and memory metric below is **Measured** directly in an isolated temporary SQLite environment on a local Windows 11 ARM64 development laptop running x64 Python 3.14.6. Live PostgreSQL server performance and multi-worker process scaling are **Not tested**."
    )
    lines.append("")

    # 1. Executive Summary
    lines.append("## 1. Executive Summary")
    lines.append("")
    max_audit_rps = max((row["throughput_rps"] for row in conc["concurrent_audits"]), default=0.0)
    max_ing_rps = max((row["throughput_rps"] for row in conc["concurrent_ingestion"]), default=0.0)
    e2e_safe = next((r for r in e2e if r["scenario"] == "safe_conversation"), None)
    e2e_large = next((r for r in e2e if r["scenario"] == "large_100_messages"), None)
    lines.append(
        f"- **Profile Executed:** `{cfg['profile_name']}` on `{env['executed_at_utc']}` (AI disabled by default, SQLite isolated backend)."
    )
    if e2e_safe:
        lines.append(
            f"- **End-to-End Audit Latency (Measured, 8-message safe):** Avg `{_fmt(e2e_safe['avg_ms'], ' ms')}`, Median `{_fmt(e2e_safe['median_ms'], ' ms')}`, p95 `{_fmt(e2e_safe['p95_ms'], ' ms')}`."
        )
    if e2e_large:
        lines.append(
            f"- **End-to-End Audit Latency (Measured, 100-message mixed):** Avg `{_fmt(e2e_large['avg_ms'], ' ms')}`, p95 `{_fmt(e2e_large['p95_ms'], ' ms')}`."
        )
    lines.append(
        f"- **Peak Single-Process HTTP Throughput (Measured on SQLite):** `{max_ing_rps:.2f} req/s` concurrent ingestion; `{max_audit_rps:.2f} req/s` concurrent full audits."
    )
    lines.append(
        f"- **Idempotent Contention (12 simultaneous clients on same conversation):** `{conc['same_conversation_idempotency_storm']['persisted_db_audits_for_conversation']}` persisted DB record(s), `{conc['same_conversation_idempotency_storm']['duplicate_audit_records_created']}` duplicates."
    )
    lines.append("")

    # 2. Hardware & Environment
    lines.append("## 2. Hardware and Environment Profile (Measured)")
    lines.append("")
    lines.append("| Property | Observed Value |")
    lines.append("|---|---|")
    lines.append(f"| Environment Classification | {env['environment_classification']} |")
    lines.append(f"| Operating System | `{env['os']}` |")
    lines.append(f"| CPU Architecture (`platform.machine()`) | `{env['cpu_architecture']}` |")
    lines.append(f"| CPU Model (`platform.processor()`) | `{env['cpu_model']}` |")
    lines.append(f"| Logical CPU Count | `{env['logical_cpu_count']}` |")
    lines.append(
        f"| Physical RAM (Total / Avail at Start) | `{_fmt(env['total_ram_mb'], ' MB')}` / `{_fmt(env['available_ram_mb_at_start'], ' MB')}` |"
    )
    lines.append(f"| Python Version | `{env['python_version']} ({env['python_implementation']})` |")
    deps = env["dependencies"]
    lines.append(
        f"| Core Libraries | FastAPI `{deps['fastapi']}`, SQLAlchemy `{deps['sqlalchemy']}`, Pydantic `{deps['pydantic']}`, Alembic `{deps['alembic']}`, Uvicorn `{deps['uvicorn']}` |"
    )
    app_cfg = env["app_configuration"]
    lines.append(
        f"| App Config | DB backend `{app_cfg['database_backend']}`, AI enabled=`{app_cfg['ai_enabled']}` (`{app_cfg['ai_provider']}`) |"
    )
    lines.append("")

    # 3 & 4. Methodology + Warmups
    lines.append("## 3. Benchmark Methodology & Iteration Configuration")
    lines.append("")
    lines.append("- **Distinction:** Microbenchmarks isolate single in-memory engine `.analyze()` / `.verify()` / `.score()` calls; end-to-end audits measure full `AuditService.start_audit()` including SQLite commits; API & concurrency benchmarks issue live loopback TCP HTTP requests to an isolated Uvicorn process.")
    lines.append("- **Timers:** Wall-clock latency uses `time.perf_counter()` (`avg`, `median`, `p95`, `p99`, `min`, `max`); CPU time uses `time.process_time()`. Percentiles (`p95` requires `n >= 5`, `p99` requires `n >= 20`) are omitted when sample size is too small.")
    lines.append(
        f"- **Warmup / Iteration Counts:** Microbenchmarks `{cfg['micro_warmup']}` warmup / `{cfg['micro_iterations']}` iters (`{cfg['large_micro_iterations']}` for 500-msg/500-finding runs); E2E audits `{cfg['e2e_warmup']}` / `{cfg['e2e_iterations']}`; HTTP API `{cfg['api_warmup']}` / `{cfg['api_iterations']}`; Concurrency `{cfg['concurrency_requests_per_level']}` reqs per tier `{cfg['concurrency_levels']}`."
    )
    lines.append("")

    # 5. Microbenchmarks
    lines.append("## 4. Analyzer & Ingestion Microbenchmarks (Measured)")
    lines.append("")
    lines.append("### Policy Engine (Mixed Rules)")
    lines.append("| Messages | Findings | Iterations | Avg (ms) | Median (ms) | p95 (ms) | p99 (ms) | CPU Avg (ms) | Throughput (ops/s) |")
    lines.append("|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in micro["policy_engine"]:
        lines.append(
            f"| {r['messages']} | {r['findings_detected']} | {r['iterations']} | {_fmt(r['avg_ms'])} | {_fmt(r['median_ms'])} | {_fmt(r['p95_ms'])} | {_fmt(r['p99_ms'])} | {_fmt(r['cpu_avg_ms'])} | {_fmt(r['ops_per_sec'])} |"
        )
    lines.append("")

    lines.append("### Privacy Analyzer (Safe vs. Privacy-Sensitive)")
    lines.append("| Messages | Variant | Findings | Avg (ms) | Median (ms) | p95 (ms) | p99 (ms) | CPU Avg (ms) | Throughput (ops/s) |")
    lines.append("|---:|---|---:|---:|---:|---:|---:|---:|---:|")
    for r in micro["privacy_analyzer"]:
        lines.append(
            f"| {r['messages']} | {r['variant']} | {r['findings_detected']} | {_fmt(r['avg_ms'])} | {_fmt(r['median_ms'])} | {_fmt(r['p95_ms'])} | {_fmt(r['p99_ms'])} | {_fmt(r['cpu_avg_ms'])} | {_fmt(r['ops_per_sec'])} |"
        )
    lines.append("")

    lines.append("### Invariant Engine")
    lines.append("| Scenario | Messages | Receipts | Avg (ms) | Median (ms) | p95 (ms) | CPU Avg (ms) | Throughput (ops/s) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for r in micro["invariant_engine"]:
        lines.append(
            f"| `{r['scenario']}` | {r['messages']} | {r['receipts']} | {_fmt(r['avg_ms'])} | {_fmt(r['median_ms'])} | {_fmt(r['p95_ms'])} | {_fmt(r['cpu_avg_ms'])} | {_fmt(r['ops_per_sec'])} |"
        )
    lines.append("")

    lines.append("### Risk Scoring Engine")
    lines.append("| Input Findings | Confirmed | Deduplicated | Score | Avg (ms) | Median (ms) | p95 (ms) | CPU Avg (ms) | Ops/s |")
    lines.append("|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in micro["risk_scoring_engine"]:
        lines.append(
            f"| {r['input_findings']} | {r['confirmed_violations']} | {r['deduplicated']} | {r['score']:.1f} | {_fmt(r['avg_ms'])} | {_fmt(r['median_ms'])} | {_fmt(r['p95_ms'])} | {_fmt(r['cpu_avg_ms'])} | {_fmt(r['ops_per_sec'])} |"
        )
    lines.append("")

    lines.append("### Ingestion Stages (Validation vs. Normalization/Hash vs. Full SQLite Persist)")
    lines.append("| Messages | Validation Avg (ms) | Norm+Hash Avg (ms) | Full DB Persist Avg (ms) | Persist p95 (ms) | Persist Throughput (ops/s) |")
    lines.append("|---:|---:|---:|---:|---:|---:|")
    for r in ingestion:
        lines.append(
            f"| {r['messages']} | {_fmt(r['validation']['avg_ms'])} | {_fmt(r['normalization_hash']['avg_ms'])} | {_fmt(r['full_ingest_persist']['avg_ms'])} | {_fmt(r['full_ingest_persist']['p95_ms'])} | {_fmt(r['full_ingest_persist']['ops_per_sec'])} |"
        )
    lines.append("")

    # 6. End-to-End Audit Results
    lines.append("## 5. End-to-End `AuditService` Execution Results (Measured on SQLite)")
    lines.append("")
    lines.append("| Scenario | Msgs | Findings | Score | Total Avg (ms) | p95 (ms) | Policy (ms) | Privacy (ms) | Invariants (ms) | Risk (ms) | DB Persist/Orch Est. (ms) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in e2e:
        s = r["stage_avg_ms"]
        lines.append(
            f"| `{r['scenario']}` | {r['messages']} | {r['findings']} | {r['risk_score']:.1f} | {_fmt(r['avg_ms'])} | {_fmt(r['p95_ms'])} | {_fmt(s['policy_ms'])} | {_fmt(s['privacy_ms'])} | {_fmt(s['invariants_ms'])} | {_fmt(s['risk_scoring_ms'])} | {_fmt(s['db_persistence_and_orchestration_ms'])} |"
        )
    lines.append("")

    # 7. API Performance
    lines.append("## 6. Live FastAPI/Uvicorn HTTP API Latency (Measured)")
    lines.append("")
    lines.append("| Endpoint | Reqs | OK / Fail | Avg (ms) | Median (ms) | p95 (ms) | p99 (ms) | Max (ms) | Req/s |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in api:
        lines.append(
            f"| `{r['endpoint']}` | {r['request_count']} | {r['successful_requests']} / {r['failed_requests']} | {_fmt(r['avg_ms'])} | {_fmt(r['median_ms'])} | {_fmt(r['p95_ms'])} | {_fmt(r['p99_ms'])} | {_fmt(r['max_ms'])} | {_fmt(r['requests_per_sec'])} |"
        )
    lines.append("")

    # 8. Concurrency Results
    lines.append("## 7. Concurrency & Burst Scaling Results (Measured, Single Uvicorn Process)")
    lines.append("")
    lines.append("### Concurrent Ingestion (`POST /api/v1/conversations`)")
    lines.append("| Concurrency | Reqs | OK / Fail | DB Locks | Avg (ms) | p95 (ms) | Max (ms) | Throughput (req/s) | Graph |")
    lines.append("|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    max_ing = max((x["throughput_rps"] for x in conc["concurrent_ingestion"]), default=1.0)
    for r in conc["concurrent_ingestion"]:
        bar = _ascii_bar(r["throughput_rps"], max_ing)
        lines.append(
            f"| {r['concurrency']} | {r['total_requests']} | {r['successful_requests']} / {r['failed_requests']} | {r['db_lock_errors']} | {_fmt(r['avg_ms'])} | {_fmt(r['p95_ms'])} | {_fmt(r['max_ms'])} | {_fmt(r['throughput_rps'])} | `{bar}` |"
        )
    lines.append("")

    lines.append("### Concurrent Full Audits (`POST /api/v1/audits/{id}`)")
    lines.append("| Concurrency | Reqs | OK / Fail | DB Locks | Avg (ms) | p95 (ms) | Max (ms) | Throughput (req/s) | Graph |")
    lines.append("|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    max_aud = max((x["throughput_rps"] for x in conc["concurrent_audits"]), default=1.0)
    for r in conc["concurrent_audits"]:
        bar = _ascii_bar(r["throughput_rps"], max_aud)
        lines.append(
            f"| {r['concurrency']} | {r['total_requests']} | {r['successful_requests']} / {r['failed_requests']} | {r['db_lock_errors']} | {_fmt(r['avg_ms'])} | {_fmt(r['p95_ms'])} | {_fmt(r['max_ms'])} | {_fmt(r['throughput_rps'])} | `{bar}` |"
        )
    lines.append("")
    storm = conc["same_conversation_idempotency_storm"]
    lines.append(
        f"**Same-Conversation Contention (12 Simultaneous Clients):** `{storm['http_201_created']}` created (`201`), `{storm['http_200_replayed']}` replayed (`200`), `{storm['unique_audit_ids_returned']}` unique audit ID, `{storm['duplicate_audit_records_created']}` duplicate DB rows."
    )
    lines.append("")

    # 9. Memory Profiling
    lines.append("## 8. Memory Profiling Results (Measured)")
    lines.append("")
    lines.append("| Phase / Workload | Traced Retained Delta (KB) | Traced Peak (KB) | Process RSS After (MB) |")
    lines.append("|---|---:|---:|---:|")
    lines.append(f"| Process Baseline (Pre-app) | — | — | {_fmt(mem['baseline_rss_mb'])} |")
    lines.append(
        f"| App Startup + Schema Init | {mem['startup']['traced_retained_delta_kb']:.1f} | {mem['startup']['traced_peak_kb']:.1f} | {_fmt(mem['startup']['rss_after_mb'])} |"
    )
    lines.append(
        f"| Small Audit (5 msgs) | {mem['small_audit_5_msgs']['traced_retained_delta_kb']:.1f} | {mem['small_audit_5_msgs']['traced_peak_kb']:.1f} | {_fmt(mem['small_audit_5_msgs']['rss_after_mb'])} |"
    )
    lines.append(
        f"| Large Audit (100 msgs) | {mem['large_audit_100_msgs']['traced_retained_delta_kb']:.1f} | {mem['large_audit_100_msgs']['traced_peak_kb']:.1f} | {_fmt(mem['large_audit_100_msgs']['rss_after_mb'])} |"
    )
    rep = mem["repeated_audits"]
    lines.append(
        f"| Repeated Audits ({rep['iterations']}x post-GC) | {rep['traced_delta_post_gc_kb']:.1f} ({rep['retained_per_audit_kb']:.2f}/audit) | {rep['traced_peak_kb']:.1f} | {_fmt(rep['rss_after_mb'])} (Δ {_fmt(rep['rss_delta_mb'], ' MB')}) |"
    )
    lines.append(
        f"| 8-Thread Concurrent Batch (16 audits) | {mem['concurrent_8_threads_16_audits']['traced_retained_delta_kb']:.1f} | {mem['concurrent_8_threads_16_audits']['traced_peak_kb']:.1f} | {_fmt(mem['concurrent_8_threads_16_audits']['rss_after_mb'])} |"
    )
    lines.append("")

    # 10 & 11. Bottleneck & Before/After Optimization Comparison
    lines.append("## 9. Bottleneck Analysis & Before/After Comparison")
    lines.append("")
    for note in results.get("bottleneck_notes", []):
        lines.append(f"- {note}")
    lines.append("")

    if comparison:
        lines.append("### Before vs. After Optimization Comparison (Measured)")
        lines.append("| Metric | Before (ms / req/s) | After (ms / req/s) | Delta |")
        lines.append("|---|---:|---:|---:|")
        for row in comparison.get("rows", []):
            lines.append(f"| `{row['metric']}` | {row['before']} | {row['after']} | {row['delta']} |")
        lines.append("")

    # 12, 13, 14. Limitations, Reproducibility, Challenge Workload Assessment
    lines.append("## 10. Assessment Against Challenge Reference Workload")
    lines.append("")
    lines.append("- **Reference Target:** ~100,000 conversations/day (~1.16 conversations/s average; ~6–12 conversations/s burst at 5–10x).")
    lines.append(
        f"- **Local Single-Process SQLite Measured Ceiling:** Ingestion peaked at `{max_ing_rps:.2f} req/s`; full audit execution peaked at `{max_audit_rps:.2f} req/s`."
    )
    lines.append(
        "- **Honest Interpretation:** On this local single-worker Windows ARM64 SQLite environment, sustained average (~1.16 req/s) and burst (~6–12 req/s) budgets can be evaluated directly against the measured throughput table above; multi-worker horizontal scaling is **Not tested** and **Unsupported** under `_get_conversation_lock` (`threading.Lock`) + file-locked SQLite."
    )
    lines.append("- **Production Architecture Needed:** Multi-worker Uvicorn/Gunicorn deployment behind PostgreSQL (`SELECT ... FOR UPDATE` on `conversations` or `pg_advisory_xact_lock`) or Redis distributed coordination.")
    lines.append("")

    lines.append("## 11. Limitations & Test Boundaries")
    lines.append("")
    lines.append("- **SQLite Only:** Measured on local file-backed SQLite; PostgreSQL runtime (`Not tested`) will have network round-trip latency differences plus true MVCC multi-writer concurrency.")
    lines.append("- **Windows ARM64 x64 Emulation:** Local benchmarks ran under Windows 11 ARM64 with Python 3.14 AMD64.")
    lines.append("- **AI Disabled:** AI-assisted advisory calls were kept disabled (`AI_ENABLED=false`) per default challenge configuration; enabling an external LLM API adds remote HTTP latency outside deterministic engine control.")
    lines.append("")

    lines.append("## 12. Reproducibility Commands")
    lines.append("")
    lines.append("```powershell")
    lines.append("# Standard full Phase 11 benchmark suite (writes JSON + phase11_benchmark_report.md)")
    lines.append(".\\.venv\\Scripts\\python.exe scripts\\run_benchmarks.py")
    lines.append("")
    lines.append("# Fast smoke benchmark profile")
    lines.append(".\\.venv\\Scripts\\python.exe scripts\\run_benchmarks.py --quick")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def write_report_files(
    results: dict[str, Any],
    *,
    output_dir: Path,
    comparison: dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    import json

    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "latest_benchmark_results.json"
    md_path = output_dir / "phase11_benchmark_report.md"
    json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    md_path.write_text(build_benchmark_markdown(results, comparison=comparison), encoding="utf-8")
    return json_path, md_path
