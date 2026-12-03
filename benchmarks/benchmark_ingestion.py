"""Microbenchmarks for conversation validation, normalization, and SQLite ingestion persistence."""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
from typing import Any

from sqlalchemy.orm import sessionmaker

from benchmarks.config import BenchmarkConfig
from benchmarks.dataset_generator import build_safe_conversation
from benchmarks.metrics import measure_callable, summarize_samples
from src.core.config import Settings
from src.database.connection import create_db_engine, init_db
from src.schemas.conversation import ConversationInput
from src.services.ingestion_service import IngestionService


def run_ingestion_benchmarks(config: BenchmarkConfig) -> list[dict[str, Any]]:
    """Measure schema validation, canonical normalization, and full SQLite ingestion separately."""
    service = IngestionService()
    norm_settings = Settings(_env_file=None, auto_create_tables=False)
    results: list[dict[str, Any]] = []

    for size in (5, 25, 100):
        base_convo = build_safe_conversation(size, conversation_id=f"bench-ing-template-{size}")
        raw_dict = base_convo.model_dump(mode="json")

        val_stats = measure_callable(
            f"validation_{size}_msgs",
            lambda payload=raw_dict: ConversationInput.model_validate(payload),
            warmup=config.micro_warmup,
            iterations=config.micro_iterations,
        )

        norm_stats = measure_callable(
            f"normalization_hash_{size}_msgs",
            lambda c=base_convo: service._fingerprint_normalized(service._normalize(c, norm_settings)),
            warmup=config.micro_warmup,
            iterations=config.micro_iterations,
        )

        # Full DB persistence on an isolated temporary SQLite database
        with tempfile.TemporaryDirectory(prefix="vg_bench_ing_") as tmpdir:
            db_path = Path(tmpdir) / "bench_ing.db"
            settings = Settings(
                _env_file=None,
                environment="test",
                database_url=f"sqlite:///{db_path.as_posix()}",
                auto_create_tables=False,
            )
            engine = create_db_engine(settings.normalized_database_url, settings=settings)
            init_db(target_engine=engine)
            session_factory = sessionmaker(
                bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
            )

            # Warmup DB writes
            for w in range(config.micro_warmup):
                with session_factory() as db:
                    c_w = base_convo.model_copy(update={"conversation_id": f"bench-warm-{size}-{w}"})
                    service.ingest_conversation(db, c_w, settings)

            elapsed_samples: list[float] = []
            cpu_samples: list[float] = []
            iters = config.e2e_iterations
            for idx in range(iters):
                c_i = base_convo.model_copy(update={"conversation_id": f"bench-pers-{size}-{idx}"})
                with session_factory() as db:
                    t0 = time.perf_counter()
                    c0 = time.process_time()
                    service.ingest_conversation(db, c_i, settings)
                    c1 = time.process_time()
                    t1 = time.perf_counter()
                elapsed_samples.append((t1 - t0) * 1000.0)
                cpu_samples.append((c1 - c0) * 1000.0)

            engine.dispose()

        persist_stats = summarize_samples(
            f"ingestion_db_persist_{size}_msgs",
            elapsed_samples,
            cpu_samples,
            warmup_iterations=config.micro_warmup,
        )

        results.append(
            {
                "messages": size,
                "validation": val_stats.to_dict(),
                "normalization_hash": norm_stats.to_dict(),
                "full_ingest_persist": persist_stats.to_dict(),
            }
        )

    return results
