"""Configuration profiles for VoiceGuard-AI Phase 11 benchmarks."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class BenchmarkConfig:
    """Iteration counts, warmup settings, and concurrency tiers."""

    profile_name: str = "standard"
    micro_warmup: int = 3
    micro_iterations: int = 25
    large_micro_iterations: int = 12
    e2e_warmup: int = 2
    e2e_iterations: int = 15
    api_warmup: int = 3
    api_iterations: int = 25
    concurrency_levels: tuple[int, ...] = (1, 2, 4, 8, 12)
    concurrency_requests_per_level: int = 24
    memory_repeat_audits: int = 40
    conversation_sizes: tuple[int, ...] = (5, 25, 100, 500)
    risk_finding_sizes: tuple[int, ...] = (1, 10, 50, 100, 500)
    enable_sqlite_wal: bool = False
    extra_notes: list[str] = field(default_factory=list)


QUICK_CONFIG = BenchmarkConfig(
    profile_name="quick",
    micro_warmup=1,
    micro_iterations=6,
    large_micro_iterations=4,
    e2e_warmup=1,
    e2e_iterations=5,
    api_warmup=1,
    api_iterations=8,
    concurrency_levels=(1, 2, 4, 8, 12),
    concurrency_requests_per_level=12,
    memory_repeat_audits=15,
)
