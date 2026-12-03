"""High-resolution timing, statistical aggregation, and Windows/POSIX hardware telemetry."""

from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import math
import os
import platform
import statistics
import sys
import time
from typing import Any, Callable

import alembic
import fastapi
import pydantic
import sqlalchemy
import uvicorn

from src.core.config import Settings


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def get_system_ram_mb() -> tuple[float | None, float | None]:
    """Return (total_ram_mb, available_ram_mb) via Win32 GlobalMemoryStatusEx when available."""
    if sys.platform != "win32":
        return None, None
    try:
        stat = _MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(stat)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            mb = 1024.0 * 1024.0
            return round(stat.ullTotalPhys / mb, 1), round(stat.ullAvailPhys / mb, 1)
    except Exception:
        pass
    return None, None


def get_process_memory_mb() -> tuple[float | None, float | None]:
    """Return (working_set_mb, peak_working_set_mb) for the current Python process."""
    if sys.platform != "win32":
        return None, None
    try:
        counters = _PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
        psapi.GetProcessMemoryInfo.restype = ctypes.c_bool
        handle = kernel32.GetCurrentProcess()
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            mb = 1024.0 * 1024.0
            return round(counters.WorkingSetSize / mb, 2), round(
                counters.PeakWorkingSetSize / mb, 2
            )
    except Exception:
        pass
    return None, None


def collect_environment_profile(settings: Settings | None = None) -> dict[str, Any]:
    """Collect factual hardware, OS, Python, library, and configuration metadata."""
    cfg = settings or Settings(_env_file=None, auto_create_tables=False)
    total_ram_mb, avail_ram_mb = get_system_ram_mb()
    return {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment_classification": "Local Windows ARM64 development laptop (x64 Python emulation)"
        if "arm" in platform.processor().lower() and platform.machine().lower() == "amd64"
        else f"Local {platform.system()} ({platform.machine()}) environment",
        "os": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "cpu_architecture": platform.machine(),
        "cpu_model": platform.processor() or "Unavailable",
        "logical_cpu_count": os.cpu_count(),
        "total_ram_mb": total_ram_mb,
        "available_ram_mb_at_start": avail_ram_mb,
        "python_version": sys.version.split()[0],
        "python_implementation": platform.python_implementation(),
        "dependencies": {
            "fastapi": fastapi.__version__,
            "sqlalchemy": sqlalchemy.__version__,
            "pydantic": pydantic.__version__,
            "alembic": alembic.__version__,
            "uvicorn": uvicorn.__version__,
        },
        "app_configuration": {
            "environment": cfg.environment,
            "database_backend": cfg.database_backend,
            "ai_enabled": cfg.ai_enabled,
            "ai_provider": cfg.ai_provider,
            "audit_api_key_configured": cfg.audit_api_key is not None,
        },
    }


def _nearest_rank_percentile(sorted_vals: list[float], pct: float) -> float:
    idx = max(0, min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


@dataclass
class LatencyStats:
    """Latency and CPU timing summary for a measured benchmark series."""

    name: str
    warmup_iterations: int
    iterations: int
    min_ms: float
    avg_ms: float
    median_ms: float
    p95_ms: float | None
    p99_ms: float | None
    max_ms: float
    elapsed_total_ms: float
    cpu_avg_ms: float
    cpu_total_ms: float
    ops_per_sec: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def summarize_samples(
    name: str,
    elapsed_ms_samples: list[float],
    cpu_ms_samples: list[float],
    *,
    warmup_iterations: int,
) -> LatencyStats:
    """Compute summary statistics, guarding p95/p99 against undersized sample counts."""
    n = len(elapsed_ms_samples)
    if n == 0:
        raise ValueError(f"No samples recorded for benchmark '{name}'")

    sorted_elapsed = sorted(elapsed_ms_samples)
    total_elapsed = sum(elapsed_ms_samples)
    total_cpu = sum(cpu_ms_samples)

    # Guard against misleading percentiles on very small sample counts
    p95 = _nearest_rank_percentile(sorted_elapsed, 95.0) if n >= 5 else None
    p99 = _nearest_rank_percentile(sorted_elapsed, 99.0) if n >= 20 else None
    ops_sec = (n / (total_elapsed / 1000.0)) if total_elapsed > 0 else 0.0

    return LatencyStats(
        name=name,
        warmup_iterations=warmup_iterations,
        iterations=n,
        min_ms=round(sorted_elapsed[0], 4),
        avg_ms=round(statistics.mean(elapsed_ms_samples), 4),
        median_ms=round(statistics.median(elapsed_ms_samples), 4),
        p95_ms=round(p95, 4) if p95 is not None else None,
        p99_ms=round(p99, 4) if p99 is not None else None,
        max_ms=round(sorted_elapsed[-1], 4),
        elapsed_total_ms=round(total_elapsed, 3),
        cpu_avg_ms=round(statistics.mean(cpu_ms_samples), 4),
        cpu_total_ms=round(total_cpu, 3),
        ops_per_sec=round(ops_sec, 2),
    )


def measure_callable(
    name: str,
    fn: Callable[[], Any],
    *,
    warmup: int = 3,
    iterations: int = 25,
) -> LatencyStats:
    """Run warmup cycles then measure wall-clock and CPU time over N iterations."""
    for _ in range(warmup):
        fn()

    elapsed_samples: list[float] = []
    cpu_samples: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        c0 = time.process_time()
        fn()
        c1 = time.process_time()
        t1 = time.perf_counter()
        elapsed_samples.append((t1 - t0) * 1000.0)
        cpu_samples.append((c1 - c0) * 1000.0)

    return summarize_samples(name, elapsed_samples, cpu_samples, warmup_iterations=warmup)
