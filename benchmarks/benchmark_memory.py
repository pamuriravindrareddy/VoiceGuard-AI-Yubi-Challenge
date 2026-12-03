"""Memory profiling across startup, small/large audits, repeated audits, and thread concurrency."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import gc
from pathlib import Path
import tempfile
import tracemalloc
from typing import Any

from sqlalchemy.orm import sessionmaker

from benchmarks.config import BenchmarkConfig
from benchmarks.dataset_generator import build_policy_mixed_conversation, build_safe_conversation
from benchmarks.metrics import get_process_memory_mb
from src.core.config import Settings
from src.database.connection import create_db_engine, init_db
from src.main import create_app
from src.schemas.audit import AuditStartRequest
from src.services.audit_service import AuditService
from src.services.ingestion_service import IngestionService


def _trace_block(fn) -> tuple[float, float, float | None]:
    """Return (traced_current_delta_kb, traced_peak_kb, process_rss_mb_after)."""
    gc.collect()
    tracemalloc.start()
    before_cur, _ = tracemalloc.get_traced_memory()
    fn()
    after_cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_after, _ = get_process_memory_mb()
    return round((after_cur - before_cur) / 1024.0, 1), round(peak / 1024.0, 1), rss_after


def run_memory_benchmarks(config: BenchmarkConfig) -> dict[str, Any]:
    """Profile traced Python heap and OS WorkingSet RSS across representative workloads."""
    baseline_rss, baseline_peak_rss = get_process_memory_mb()

    with tempfile.TemporaryDirectory(prefix="vg_bench_mem_") as tmpdir:
        db_path = Path(tmpdir) / "bench_mem.db"
        settings = Settings(
            _env_file=None,
            environment="test",
            database_url=f"sqlite:///{db_path.as_posix()}",
            auto_create_tables=False,
            ai_enabled=False,
            ai_provider="disabled",
        )

        # 1. App startup + DB schema initialization + engine instantiation
        app_ref: dict[str, Any] = {}

        def _startup() -> None:
            app_ref["app"] = create_app(custom_settings=settings)
            eng = create_db_engine(settings.normalized_database_url, settings=settings)
            init_db(target_engine=eng)
            app_ref["engine"] = eng
            app_ref["audit_service"] = AuditService()
            app_ref["ingest_service"] = IngestionService()

        startup_delta_kb, startup_peak_kb, rss_after_startup = _trace_block(_startup)

        engine = app_ref["engine"]
        session_factory = sessionmaker(
            bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
        )
        audit_service: AuditService = app_ref["audit_service"]
        ingest_service: IngestionService = app_ref["ingest_service"]

        small_convo = build_safe_conversation(5, conversation_id="mem-small-5")
        large_convo = build_policy_mixed_conversation(100, conversation_id="mem-large-100")
        with session_factory() as db:
            ingest_service.ingest_conversation(db, small_convo, settings)
            ingest_service.ingest_conversation(db, large_convo, settings)

        # 2. Small audit memory
        def _small_audit() -> None:
            with session_factory() as db:
                audit_service.start_audit(
                    db, "mem-small-5", AuditStartRequest(force_reaudit=True), settings
                )

        small_delta_kb, small_peak_kb, rss_after_small = _trace_block(_small_audit)

        # 3. Large audit memory (100 msgs)
        def _large_audit() -> None:
            with session_factory() as db:
                audit_service.start_audit(
                    db, "mem-large-100", AuditStartRequest(force_reaudit=True), settings
                )

        large_delta_kb, large_peak_kb, rss_after_large = _trace_block(_large_audit)

        # 4. Repeated sequential audit executions (growth vs temporary check)
        gc.collect()
        rss_before_repeat, _ = get_process_memory_mb()
        tracemalloc.start()
        repeat_start_cur, _ = tracemalloc.get_traced_memory()
        for _ in range(config.memory_repeat_audits):
            with session_factory() as db:
                audit_service.start_audit(
                    db, "mem-large-100", AuditStartRequest(force_reaudit=True), settings
                )
        repeat_end_cur_pre_gc, repeat_peak = tracemalloc.get_traced_memory()
        gc.collect()
        repeat_end_cur_post_gc, _ = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        rss_after_repeat, rss_peak_end = get_process_memory_mb()

        # 5. Threaded in-process audit concurrency memory (8 workers)
        def _thread_audit(idx: int) -> None:
            cid = f"mem-conc-{idx}"
            c = build_policy_mixed_conversation(15, conversation_id=cid)
            with session_factory() as db:
                ingest_service.ingest_conversation(db, c, settings)
                audit_service.start_audit(db, cid, AuditStartRequest(), settings)

        def _concurrent_batch() -> None:
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(_thread_audit, range(16)))

        conc_delta_kb, conc_peak_kb, rss_after_conc = _trace_block(_concurrent_batch)

        engine.dispose()

    retained_per_repeat_kb = round(
        (repeat_end_cur_post_gc - repeat_start_cur) / 1024.0 / max(1, config.memory_repeat_audits),
        2,
    )
    rss_growth_repeat_mb = (
        round((rss_after_repeat - rss_before_repeat), 2)
        if rss_after_repeat is not None and rss_before_repeat is not None
        else None
    )

    return {
        "baseline_rss_mb": baseline_rss,
        "baseline_peak_rss_mb": baseline_peak_rss,
        "startup": {
            "traced_retained_delta_kb": startup_delta_kb,
            "traced_peak_kb": startup_peak_kb,
            "rss_after_mb": rss_after_startup,
        },
        "small_audit_5_msgs": {
            "traced_retained_delta_kb": small_delta_kb,
            "traced_peak_kb": small_peak_kb,
            "rss_after_mb": rss_after_small,
        },
        "large_audit_100_msgs": {
            "traced_retained_delta_kb": large_delta_kb,
            "traced_peak_kb": large_peak_kb,
            "rss_after_mb": rss_after_large,
        },
        "repeated_audits": {
            "iterations": config.memory_repeat_audits,
            "traced_peak_kb": round(repeat_peak / 1024.0, 1),
            "traced_delta_pre_gc_kb": round((repeat_end_cur_pre_gc - repeat_start_cur) / 1024.0, 1),
            "traced_delta_post_gc_kb": round((repeat_end_cur_post_gc - repeat_start_cur) / 1024.0, 1),
            "retained_per_audit_kb": retained_per_repeat_kb,
            "rss_before_mb": rss_before_repeat,
            "rss_after_mb": rss_after_repeat,
            "rss_delta_mb": rss_growth_repeat_mb,
        },
        "concurrent_8_threads_16_audits": {
            "traced_retained_delta_kb": conc_delta_kb,
            "traced_peak_kb": conc_peak_kb,
            "rss_after_mb": rss_after_conc,
        },
        "final_peak_rss_mb": rss_peak_end,
    }
