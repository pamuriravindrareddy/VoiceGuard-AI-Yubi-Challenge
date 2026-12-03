"""Concurrency and burst load benchmarks across 1, 2, 4, 8, and 12 concurrent HTTP clients."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
from typing import Any
import urllib.error
import urllib.request

from benchmarks.benchmark_api import live_benchmark_server
from benchmarks.config import BenchmarkConfig
from benchmarks.dataset_generator import build_policy_mixed_conversation
from benchmarks.metrics import _PROCESS_MEMORY_COUNTERS, summarize_samples


def _get_pid_working_set_mb(pid: int) -> float | None:
    if sys.platform != "win32":
        return None
    try:
        PROCESS_QUERY_INFORMATION = 0x0400
        PROCESS_VM_READ = 0x0010
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_bool, ctypes.c_ulong]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
        psapi.GetProcessMemoryInfo.restype = ctypes.c_bool

        handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not handle:
            return None
        try:
            counters = _PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return round(counters.WorkingSetSize / (1024.0 * 1024.0), 2)
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None
    return None


def _http_call(
    method: str,
    url: str,
    headers: dict[str, str],
    body: dict[str, Any] | None = None,
) -> tuple[int, float, str, dict[str, Any] | None]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            raw = resp.read()
            t1 = time.perf_counter()
            return resp.status, (t1 - t0) * 1000.0, "", json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        t1 = time.perf_counter()
        err_text = exc.read().decode("utf-8", errors="replace")
        return exc.code, (t1 - t0) * 1000.0, err_text, None
    except TimeoutError:
        t1 = time.perf_counter()
        return 0, (t1 - t0) * 1000.0, "timeout", None
    except Exception as exc:
        t1 = time.perf_counter()
        return 0, (t1 - t0) * 1000.0, type(exc).__name__, None


def run_concurrency_benchmarks(config: BenchmarkConfig) -> dict[str, Any]:
    """Measure concurrent HTTP ingestion, concurrent audits, and idempotent contention."""
    template = build_policy_mixed_conversation(10, conversation_id="conc-template").model_dump(
        mode="json"
    )
    ingest_levels: list[dict[str, Any]] = []
    audit_levels: list[dict[str, Any]] = []
    idempotency_contention: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="vg_bench_conc_", ignore_cleanup_errors=True) as tmpdir:
        db_path = Path(tmpdir) / "bench_conc.db"
        with live_benchmark_server(db_path, enable_sqlite_wal=config.enable_sqlite_wal) as (
            base_url,
            headers,
            proc,
        ):
            server_rss_start = _get_pid_working_set_mb(proc.pid)

            # 1. Concurrent Ingestion across 1, 2, 4, 8, 12 workers
            for workers in config.concurrency_levels:
                total_reqs = max(workers, config.concurrency_requests_per_level)

                def _ingest_task(idx: int, w: int = workers) -> tuple[int, float, str, dict | None]:
                    payload = {**template, "conversation_id": f"conc-ing-w{w}-{idx}"}
                    return _http_call(
                        "POST", f"{base_url}/api/v1/conversations", headers, payload
                    )

                wall_start = time.perf_counter()
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    outcomes = list(pool.map(_ingest_task, range(total_reqs)))
                wall_sec = time.perf_counter() - wall_start

                latencies = [ms for _, ms, _, _ in outcomes]
                ok = sum(1 for code, _, _, _ in outcomes if 200 <= code < 300)
                fail = len(outcomes) - ok
                timeouts = sum(1 for code, _, err, _ in outcomes if code == 0 and "timeout" in err)
                db_locks = sum(1 for _, _, err, _ in outcomes if "database is locked" in err.lower())
                stats = summarize_samples(f"conc_ingest_{workers}", latencies, [0.0] * len(latencies), warmup_iterations=0)

                ingest_levels.append(
                    {
                        "concurrency": workers,
                        "total_requests": len(outcomes),
                        "successful_requests": ok,
                        "failed_requests": fail,
                        "timeouts": timeouts,
                        "db_lock_errors": db_locks,
                        "wall_time_sec": round(wall_sec, 3),
                        "throughput_rps": round(ok / wall_sec, 2) if wall_sec > 0 else 0.0,
                        "avg_ms": stats.avg_ms,
                        "median_ms": stats.median_ms,
                        "p95_ms": stats.p95_ms,
                        "p99_ms": stats.p99_ms,
                        "max_ms": stats.max_ms,
                        "server_rss_mb": _get_pid_working_set_mb(proc.pid),
                    }
                )

            # 2. Seed distinct conversations for concurrent distinct audits
            max_reqs = max(config.concurrency_requests_per_level, max(config.concurrency_levels))
            seed_ids: list[str] = []
            for idx in range(max_reqs):
                cid = f"conc-aud-seed-{idx}"
                seed_ids.append(cid)
                _http_call(
                    "POST",
                    f"{base_url}/api/v1/conversations",
                    headers,
                    {**template, "conversation_id": cid},
                )

            for workers in config.concurrency_levels:
                total_reqs = max(workers, config.concurrency_requests_per_level)

                def _audit_task(idx: int) -> tuple[int, float, str, dict | None]:
                    cid = seed_ids[idx % len(seed_ids)]
                    return _http_call(
                        "POST",
                        f"{base_url}/api/v1/audits/{cid}",
                        headers,
                        {"force_reaudit": True},
                    )

                wall_start = time.perf_counter()
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    outcomes = list(pool.map(_audit_task, range(total_reqs)))
                wall_sec = time.perf_counter() - wall_start

                latencies = [ms for _, ms, _, _ in outcomes]
                ok = sum(1 for code, _, _, _ in outcomes if 200 <= code < 300)
                fail = len(outcomes) - ok
                timeouts = sum(1 for code, _, err, _ in outcomes if code == 0 and "timeout" in err)
                db_locks = sum(1 for _, _, err, _ in outcomes if "database is locked" in err.lower())
                stats = summarize_samples(f"conc_audit_{workers}", latencies, [0.0] * len(latencies), warmup_iterations=0)

                audit_levels.append(
                    {
                        "concurrency": workers,
                        "total_requests": len(outcomes),
                        "successful_requests": ok,
                        "failed_requests": fail,
                        "timeouts": timeouts,
                        "db_lock_errors": db_locks,
                        "wall_time_sec": round(wall_sec, 3),
                        "throughput_rps": round(ok / wall_sec, 2) if wall_sec > 0 else 0.0,
                        "avg_ms": stats.avg_ms,
                        "median_ms": stats.median_ms,
                        "p95_ms": stats.p95_ms,
                        "p99_ms": stats.p99_ms,
                        "max_ms": stats.max_ms,
                        "server_rss_mb": _get_pid_working_set_mb(proc.pid),
                    }
                )

            # 3. Same-conversation contention & idempotency check (12 simultaneous threads)
            same_cid = "conc-same-idempotent-1"
            _http_call(
                "POST",
                f"{base_url}/api/v1/conversations",
                headers,
                {**template, "conversation_id": same_cid},
            )
            with ThreadPoolExecutor(max_workers=12) as pool:
                same_outcomes = list(
                    pool.map(
                        lambda _: _http_call(
                            "POST", f"{base_url}/api/v1/audits/{same_cid}", headers, {}
                        ),
                        range(12),
                    )
                )
            _, _, _, history_json = _http_call(
                "GET", f"{base_url}/api/v1/audits/conversation/{same_cid}", headers
            )
            created_201 = sum(1 for code, _, _, _ in same_outcomes if code == 201)
            replayed_200 = sum(1 for code, _, _, _ in same_outcomes if code == 200)
            unique_audit_ids = {
                body["audit_id"] for _, _, _, body in same_outcomes if isinstance(body, dict) and "audit_id" in body
            }
            persisted_count = history_json["total"] if isinstance(history_json, dict) else None
            idempotency_contention = {
                "concurrent_clients": 12,
                "http_201_created": created_201,
                "http_200_replayed": replayed_200,
                "unique_audit_ids_returned": len(unique_audit_ids),
                "persisted_db_audits_for_conversation": persisted_count,
                "duplicate_audit_records_created": max(0, (persisted_count or 1) - 1),
            }

            server_rss_end = _get_pid_working_set_mb(proc.pid)

    return {
        "execution_model": "Single Python Uvicorn worker process (in-memory _get_conversation_lock + SQLite)",
        "multi_process_tested": False,
        "server_rss_start_mb": server_rss_start,
        "server_rss_end_mb": server_rss_end,
        "concurrent_ingestion": ingest_levels,
        "concurrent_audits": audit_levels,
        "same_conversation_idempotency_storm": idempotency_contention,
    }
