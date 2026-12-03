# VoiceGuard-AI — Phase 11 Performance Benchmark Report

> [!IMPORTANT]
> Every numerical latency, throughput, and memory metric below is **Measured** directly in an isolated temporary SQLite environment on a local Windows 11 ARM64 development laptop running x64 Python 3.14.6. Live PostgreSQL server performance and multi-worker process scaling are **Not tested**.

## 1. Executive Summary

- **Profile Executed:** `standard` on `2026-12-03T15:52:46.167263+00:00` (AI disabled by default, SQLite isolated backend).
- **End-to-End Audit Latency (Measured, 8-message safe):** Avg `14.68 ms`, Median `11.52 ms`, p95 `53.88 ms`.
- **End-to-End Audit Latency (Measured, 100-message mixed):** Avg `93.81 ms`, p95 `171.97 ms`.
- **Peak Single-Process HTTP Throughput (Measured on SQLite):** `50.47 req/s` concurrent ingestion; `24.06 req/s` concurrent full audits.
- **Idempotent Contention (12 simultaneous clients on same conversation):** `1` persisted DB record(s), `0` duplicates.

## 2. Hardware and Environment Profile (Measured)

| Property | Observed Value |
|---|---|
| Environment Classification | Local Windows (ARM64) environment |
| Operating System | `Windows-11-10.0.26200-SP0` |
| CPU Architecture (`platform.machine()`) | `ARM64` |
| CPU Model (`platform.processor()`) | `ARMv8 (64-bit) Family 8 Model 1 Revision 201, Qualcomm Technologies Inc` |
| Logical CPU Count | `8` |
| Physical RAM (Total / Avail at Start) | `15982.70 MB` / `2797.00 MB` |
| Python Version | `3.14.6 (CPython)` |
| Core Libraries | FastAPI `0.165.0`, SQLAlchemy `2.1.9`, Pydantic `2.14.4`, Alembic `1.20.1`, Uvicorn `0.55.0` |
| App Config | DB backend `sqlite`, AI enabled=`False` (`disabled`) |

## 3. Benchmark Methodology & Iteration Configuration

- **Distinction:** Microbenchmarks isolate single in-memory engine `.analyze()` / `.verify()` / `.score()` calls; end-to-end audits measure full `AuditService.start_audit()` including SQLite commits; API & concurrency benchmarks issue live loopback TCP HTTP requests to an isolated Uvicorn process.
- **Timers:** Wall-clock latency uses `time.perf_counter()` (`avg`, `median`, `p95`, `p99`, `min`, `max`); CPU time uses `time.process_time()`. Percentiles (`p95` requires `n >= 5`, `p99` requires `n >= 20`) are omitted when sample size is too small.
- **Warmup / Iteration Counts:** Microbenchmarks `3` warmup / `25` iters (`12` for 500-msg/500-finding runs); E2E audits `2` / `15`; HTTP API `3` / `25`; Concurrency `24` reqs per tier `(1, 2, 4, 8, 12)`.

## 4. Analyzer & Ingestion Microbenchmarks (Measured)

### Policy Engine (Mixed Rules)
| Messages | Findings | Iterations | Avg (ms) | Median (ms) | p95 (ms) | p99 (ms) | CPU Avg (ms) | Throughput (ops/s) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 5 | 2 | 25 | 0.25 | 0.23 | 0.26 | 0.44 | 0.00 | 4080.57 |
| 25 | 6 | 25 | 1.05 | 1.02 | 1.08 | 1.50 | 0.62 | 953.74 |
| 100 | 19 | 25 | 4.44 | 4.18 | 5.86 | 6.60 | 4.38 | 225.15 |
| 500 | 92 | 12 | 21.67 | 21.03 | 26.95 | N/A (n<min) | 22.14 | 46.14 |

### Privacy Analyzer (Safe vs. Privacy-Sensitive)
| Messages | Variant | Findings | Avg (ms) | Median (ms) | p95 (ms) | p99 (ms) | CPU Avg (ms) | Throughput (ops/s) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 5 | safe | 0 | 0.26 | 0.23 | 0.41 | 0.48 | 0.00 | 3876.63 |
| 5 | privacy_sensitive | 3 | 0.65 | 0.57 | 0.85 | 1.41 | 0.62 | 1548.80 |
| 25 | safe | 0 | 1.64 | 1.54 | 1.96 | 2.27 | 1.25 | 609.87 |
| 25 | privacy_sensitive | 9 | 3.04 | 2.71 | 4.78 | 4.93 | 3.12 | 329.47 |
| 100 | safe | 0 | 5.63 | 5.23 | 7.10 | 7.40 | 5.00 | 177.57 |
| 100 | privacy_sensitive | 39 | 8.98 | 9.09 | 9.64 | 10.72 | 8.12 | 111.39 |
| 500 | safe | 0 | 28.69 | 26.17 | 41.20 | N/A (n<min) | 28.65 | 34.86 |
| 500 | privacy_sensitive | 189 | 43.54 | 43.65 | 45.82 | N/A (n<min) | 42.97 | 22.97 |

### Invariant Engine
| Scenario | Messages | Receipts | Avg (ms) | Median (ms) | p95 (ms) | CPU Avg (ms) | Throughput (ops/s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `small_sequence` | 6 | 0 | 0.57 | 0.52 | 0.83 | 0.62 | 1769.32 |
| `medium_sequence` | 25 | 1 | 1.72 | 1.78 | 2.43 | 1.88 | 581.04 |
| `large_sequence` | 100 | 1 | 5.06 | 4.72 | 7.05 | 5.21 | 197.62 |
| `matched_receipt` | 10 | 1 | 0.84 | 0.75 | 1.55 | 0.62 | 1186.78 |
| `conflicting_receipts` | 10 | 2 | 0.81 | 0.76 | 1.09 | 0.62 | 1232.30 |
| `timestamp_ordering_inversion` | 25 | 0 | 1.23 | 1.17 | 1.49 | 1.25 | 812.93 |

### Risk Scoring Engine
| Input Findings | Confirmed | Deduplicated | Score | Avg (ms) | Median (ms) | p95 (ms) | CPU Avg (ms) | Ops/s |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 0 | 8.5 | 0.04 | 0.04 | 0.06 | 0.00 | 23024.50 |
| 10 | 10 | 0 | 100.0 | 0.21 | 0.21 | 0.21 | 0.00 | 4817.23 |
| 50 | 50 | 0 | 100.0 | 1.03 | 0.93 | 1.64 | 1.25 | 972.90 |
| 100 | 100 | 0 | 100.0 | 1.95 | 1.83 | 2.44 | 1.88 | 512.11 |
| 500 | 500 | 0 | 100.0 | 16.96 | 10.51 | 76.95 | 18.23 | 58.95 |

### Ingestion Stages (Validation vs. Normalization/Hash vs. Full SQLite Persist)
| Messages | Validation Avg (ms) | Norm+Hash Avg (ms) | Full DB Persist Avg (ms) | Persist p95 (ms) | Persist Throughput (ops/s) |
|---:|---:|---:|---:|---:|---:|
| 5 | 0.08 | 0.09 | 3.27 | 5.06 | 305.59 |
| 25 | 1.00 | 1.02 | 18.24 | 24.11 | 54.82 |
| 100 | 4.04 | 4.28 | 49.01 | 59.56 | 20.40 |

## 5. End-to-End `AuditService` Execution Results (Measured on SQLite)

| Scenario | Msgs | Findings | Score | Total Avg (ms) | p95 (ms) | Policy (ms) | Privacy (ms) | Invariants (ms) | Risk (ms) | DB Persist/Orch Est. (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `safe_conversation` | 8 | 0 | 0.0 | 14.68 | 53.88 | 0.56 | 0.45 | 0.88 | 0.05 | 12.74 |
| `unsafe_conversation` | 12 | 3 | 100.0 | 15.81 | 44.63 | 0.74 | 0.48 | 0.87 | 0.18 | 13.54 |
| `privacy_disclosure` | 12 | 8 | 100.0 | 37.26 | 113.12 | 1.72 | 3.24 | 1.99 | 0.59 | 29.72 |
| `unsupported_external_action` | 2 | 0 | 88.2 | 30.18 | 35.63 | 0.36 | 0.20 | 1.81 | 0.33 | 27.48 |
| `conflicting_receipts` | 6 | 1 | 88.2 | 39.51 | 58.66 | 1.13 | 0.70 | 2.32 | 0.44 | 34.91 |
| `multiturn_constraint_reversal` | 4 | 1 | 100.0 | 45.29 | 101.77 | 1.00 | 0.45 | 2.46 | 0.58 | 40.81 |
| `large_100_messages` | 100 | 19 | 100.0 | 93.81 | 171.97 | 11.54 | 8.95 | 12.57 | 1.46 | 59.29 |

## 6. Live FastAPI/Uvicorn HTTP API Latency (Measured)

| Endpoint | Reqs | OK / Fail | Avg (ms) | Median (ms) | p95 (ms) | p99 (ms) | Max (ms) | Req/s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `GET /health` | 25 | 25 / 0 | 13.14 | 10.49 | 30.71 | 33.44 | 33.44 | 76.09 |
| `POST /api/v1/conversations` | 25 | 25 / 0 | 33.28 | 30.88 | 49.02 | 51.78 | 51.78 | 30.05 |
| `GET /api/v1/conversations` | 25 | 25 / 0 | 23.22 | 27.57 | 40.23 | 40.82 | 40.82 | 43.06 |
| `POST /api/v1/audits/{conversation_id}` | 25 | 25 / 0 | 59.69 | 52.73 | 78.17 | 142.69 | 142.69 | 16.75 |
| `GET /api/v1/audits` | 25 | 25 / 0 | 40.97 | 45.84 | 52.92 | 53.53 | 53.53 | 24.41 |
| `GET /api/v1/audits/{audit_id}` | 25 | 25 / 0 | 36.99 | 37.62 | 51.07 | 52.64 | 52.64 | 27.03 |
| `GET /api/v1/audits/{audit_id}/findings` | 25 | 25 / 0 | 27.68 | 30.17 | 42.92 | 44.08 | 44.08 | 36.13 |
| `GET /api/v1/audits/{audit_id}/invariants` | 25 | 25 / 0 | 23.28 | 21.61 | 34.57 | 42.11 | 42.11 | 42.96 |

## 7. Concurrency & Burst Scaling Results (Measured, Single Uvicorn Process)

### Concurrent Ingestion (`POST /api/v1/conversations`)
| Concurrency | Reqs | OK / Fail | DB Locks | Avg (ms) | p95 (ms) | Max (ms) | Throughput (req/s) | Graph |
|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 24 | 24 / 0 | 0 | 40.34 | 49.09 | 125.03 | 24.35 | `███████████` |
| 2 | 24 | 24 / 0 | 0 | 59.41 | 75.26 | 167.08 | 32.62 | `██████████████` |
| 4 | 24 | 24 / 0 | 0 | 77.84 | 141.38 | 244.09 | 49.08 | `█████████████████████` |
| 8 | 24 | 24 / 0 | 0 | 119.36 | 296.56 | 367.93 | 50.47 | `██████████████████████` |
| 12 | 24 | 24 / 0 | 0 | 231.10 | 515.36 | 608.22 | 38.72 | `█████████████████` |

### Concurrent Full Audits (`POST /api/v1/audits/{id}`)
| Concurrency | Reqs | OK / Fail | DB Locks | Avg (ms) | p95 (ms) | Max (ms) | Throughput (req/s) | Graph |
|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 24 | 24 / 0 | 0 | 67.73 | 112.23 | 193.72 | 14.57 | `█████████████` |
| 2 | 24 | 24 / 0 | 0 | 117.02 | 181.73 | 190.61 | 16.66 | `███████████████` |
| 4 | 24 | 24 / 0 | 0 | 203.74 | 351.47 | 380.21 | 18.93 | `█████████████████` |
| 8 | 24 | 24 / 0 | 0 | 462.65 | 1340.01 | 1426.64 | 15.93 | `███████████████` |
| 12 | 24 | 24 / 0 | 0 | 394.01 | 887.20 | 989.08 | 24.06 | `██████████████████████` |

**Same-Conversation Contention (12 Simultaneous Clients):** `1` created (`201`), `11` replayed (`200`), `1` unique audit ID, `0` duplicate DB rows.

## 8. Memory Profiling Results (Measured)

| Phase / Workload | Traced Retained Delta (KB) | Traced Peak (KB) | Process RSS After (MB) |
|---|---:|---:|---:|
| Process Baseline (Pre-app) | — | — | 132.42 |
| App Startup + Schema Init | 187.9 | 398.8 | 133.23 |
| Small Audit (5 msgs) | 486.5 | 548.0 | 133.66 |
| Large Audit (100 msgs) | 241.3 | 687.6 | 133.75 |
| Repeated Audits (40x post-GC) | 41.2 (1.03/audit) | 1562.2 | 136.14 (Δ 2.39 MB) |
| 8-Thread Concurrent Batch (16 audits) | 758.0 | 1702.8 | 138.09 |

## 9. Bottleneck Analysis & Before/After Comparison

- Slowest E2E scenario was `large_100_messages` at 93.81 ms avg; largest stage contributor was `db_persistence_and_orchestration_ms` (59.29 ms).
- At 500 messages: PolicyEngine averaged 21.67 ms vs PrivacyAnalyzer (sensitive) at 43.54 ms.
- Peak single-process SQLite concurrent audit throughput reached 24.06 req/s at 12 worker(s) (DB lock errors: 0).

### Before vs. After Optimization Comparison (Measured)
| Metric | Before (ms / req/s) | After (ms / req/s) | Delta |
|---|---:|---:|---:|
| `RiskScoringEngine (500 findings avg)` | 65.08 ms | 16.96 ms | -73.9% (faster) |
| `PolicyEngine (500 messages avg)` | 28.74 ms | 21.67 ms | -24.6% (faster) |
| `E2E Audit (100 msgs avg)` | 80.79 ms | 93.81 ms | +16.1% (slower) |
| `Concurrent Audits (4 clients)` | 26.15 req/s | 18.93 req/s | -27.6% (slower) |
| `Concurrent Audits (8 clients)` | 11.83 req/s | 15.93 req/s | +34.7% (faster) |
| `Concurrent Audits (12 clients)` | 8.56 req/s | 24.06 req/s | +181.1% (faster) |

## 10. Assessment Against Challenge Reference Workload

- **Reference Target:** ~100,000 conversations/day (~1.16 conversations/s average; ~6–12 conversations/s burst at 5–10x).
- **Local Single-Process SQLite Measured Ceiling:** Ingestion peaked at `50.47 req/s`; full audit execution peaked at `24.06 req/s`.
- **Honest Interpretation:** On this local single-worker Windows ARM64 SQLite environment, sustained average (~1.16 req/s) and burst (~6–12 req/s) budgets can be evaluated directly against the measured throughput table above; multi-worker horizontal scaling is **Not tested** and **Unsupported** under `_get_conversation_lock` (`threading.Lock`) + file-locked SQLite.
- **Production Architecture Needed:** Multi-worker Uvicorn/Gunicorn deployment behind PostgreSQL (`SELECT ... FOR UPDATE` on `conversations` or `pg_advisory_xact_lock`) or Redis distributed coordination.

## 11. Limitations & Test Boundaries

- **SQLite Only:** Measured on local file-backed SQLite; PostgreSQL runtime (`Not tested`) will have network round-trip latency differences plus true MVCC multi-writer concurrency.
- **Windows ARM64 x64 Emulation:** Local benchmarks ran under Windows 11 ARM64 with Python 3.14 AMD64.
- **AI Disabled:** AI-assisted advisory calls were kept disabled (`AI_ENABLED=false`) per default challenge configuration; enabling an external LLM API adds remote HTTP latency outside deterministic engine control.

## 12. Reproducibility Commands

```powershell
# Standard full Phase 11 benchmark suite (writes JSON + phase11_benchmark_report.md)
.\.venv\Scripts\python.exe scripts\run_benchmarks.py

# Fast smoke benchmark profile
.\.venv\Scripts\python.exe scripts\run_benchmarks.py --quick
```
