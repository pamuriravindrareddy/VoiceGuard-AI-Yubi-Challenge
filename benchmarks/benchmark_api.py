"""Live FastAPI/Uvicorn HTTP API latency benchmarks over loopback TCP."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterator
import urllib.error
import urllib.request

from benchmarks.config import BenchmarkConfig
from benchmarks.dataset_generator import build_policy_mixed_conversation
from benchmarks.metrics import summarize_samples

_PROJECT_ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def live_benchmark_server(
    db_path: Path,
    *,
    api_key: str = "bench-api-key",
    enable_sqlite_wal: bool = False,
) -> Iterator[tuple[str, dict[str, str], subprocess.Popen[bytes]]]:
    """Launch an isolated Uvicorn FastAPI instance backed by an isolated SQLite database."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    if enable_sqlite_wal:
        import sqlite3

        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.close()

    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    env["ENVIRONMENT"] = "development"
    env["AI_ENABLED"] = "false"
    env["AI_PROVIDER"] = "disabled"
    env["AUDIT_API_KEY"] = api_key
    env["LOG_LEVEL"] = "WARNING"

    log_path = db_path.parent / "uvicorn_bench.log"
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
            "--no-access-log",
        ],
        cwd=str(_PROJECT_ROOT),
        env=env,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
    )

    base_url = f"http://127.0.0.1:{port}"
    headers = {"X-API-Key": api_key, "Content-Type": "application/json"}

    try:
        ready = False
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"{base_url}/health", timeout=1.0) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.2)
        if not ready:
            log_handle.flush()
            raise RuntimeError(
                f"Benchmark Uvicorn server failed to start:\n{log_path.read_text(encoding='utf-8', errors='replace')}"
            )
        yield base_url, headers, proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        log_handle.close()


def _request_timed(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    body: dict[str, Any] | None = None,
) -> tuple[int, float, dict[str, Any] | list[Any] | None]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            raw = resp.read()
            t1 = time.perf_counter()
            return resp.status, (t1 - t0) * 1000.0, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        t1 = time.perf_counter()
        return exc.code, (t1 - t0) * 1000.0, None
    except Exception:
        t1 = time.perf_counter()
        return 0, (t1 - t0) * 1000.0, None


def run_api_benchmarks(config: BenchmarkConfig) -> list[dict[str, Any]]:
    """Measure HTTP latency and throughput across all 8 required VoiceGuard-AI endpoints."""
    sample_convo = build_policy_mixed_conversation(10, conversation_id="api-bench-seed").model_dump(
        mode="json"
    )
    results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="vg_bench_api_", ignore_cleanup_errors=True) as tmpdir:
        db_path = Path(tmpdir) / "bench_api.db"
        with live_benchmark_server(db_path, enable_sqlite_wal=config.enable_sqlite_wal) as (
            base_url,
            headers,
            _,
        ):
            # Seed 1 conversation & 1 audit for GET benchmarks
            st, _, _ = _request_timed(
                "POST",
                f"{base_url}/api/v1/conversations",
                headers=headers,
                body=sample_convo,
            )
            assert st in (200, 201)
            st_aud, _, aud_json = _request_timed(
                "POST",
                f"{base_url}/api/v1/audits/api-bench-seed",
                headers=headers,
                body={},
            )
            assert st_aud in (200, 201) and isinstance(aud_json, dict)
            seed_audit_id = aud_json["audit_id"]

            endpoints = [
                ("GET /health", "GET", lambda idx: f"{base_url}/health", lambda idx: None),
                (
                    "POST /api/v1/conversations",
                    "POST",
                    lambda idx: f"{base_url}/api/v1/conversations",
                    lambda idx: {**sample_convo, "conversation_id": f"api-bench-ing-{idx}"},
                ),
                (
                    "GET /api/v1/conversations",
                    "GET",
                    lambda idx: f"{base_url}/api/v1/conversations?page=1&page_size=20",
                    lambda idx: None,
                ),
                (
                    "POST /api/v1/audits/{conversation_id}",
                    "POST",
                    lambda idx: f"{base_url}/api/v1/audits/api-bench-seed",
                    lambda idx: {"force_reaudit": True},
                ),
                (
                    "GET /api/v1/audits",
                    "GET",
                    lambda idx: f"{base_url}/api/v1/audits?page=1&page_size=20",
                    lambda idx: None,
                ),
                (
                    "GET /api/v1/audits/{audit_id}",
                    "GET",
                    lambda idx: f"{base_url}/api/v1/audits/{seed_audit_id}",
                    lambda idx: None,
                ),
                (
                    "GET /api/v1/audits/{audit_id}/findings",
                    "GET",
                    lambda idx: f"{base_url}/api/v1/audits/{seed_audit_id}/findings",
                    lambda idx: None,
                ),
                (
                    "GET /api/v1/audits/{audit_id}/invariants",
                    "GET",
                    lambda idx: f"{base_url}/api/v1/audits/{seed_audit_id}/invariants",
                    lambda idx: None,
                ),
            ]

            for label, method, url_fn, body_fn in endpoints:
                for w in range(config.api_warmup):
                    _request_timed(method, url_fn(f"warm-{w}"), headers=headers, body=body_fn(f"warm-{w}"))

                latencies: list[float] = []
                status_dist: dict[str, int] = {}
                ok_count = 0
                fail_count = 0

                for i in range(config.api_iterations):
                    code, ms, _ = _request_timed(
                        method, url_fn(f"run-{i}"), headers=headers, body=body_fn(f"run-{i}")
                    )
                    latencies.append(ms)
                    key = str(code)
                    status_dist[key] = status_dist.get(key, 0) + 1
                    if 200 <= code < 300:
                        ok_count += 1
                    else:
                        fail_count += 1

                stats = summarize_samples(
                    label,
                    latencies,
                    [0.0] * len(latencies),  # HTTP client waits on remote server process
                    warmup_iterations=config.api_warmup,
                )
                results.append(
                    {
                        "endpoint": label,
                        "request_count": config.api_iterations,
                        "successful_requests": ok_count,
                        "failed_requests": fail_count,
                        "status_distribution": status_dist,
                        "avg_ms": stats.avg_ms,
                        "median_ms": stats.median_ms,
                        "p95_ms": stats.p95_ms,
                        "p99_ms": stats.p99_ms,
                        "min_ms": stats.min_ms,
                        "max_ms": stats.max_ms,
                        "requests_per_sec": stats.ops_per_sec,
                    }
                )

    return results
