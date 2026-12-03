"""Abstract interfaces for deterministic analyzers and optional AI-assisted semantic layers."""

from abc import ABC, abstractmethod

from src.schemas.conversation import ConversationInput
from src.schemas.violation import (
    AIAdvisoryFinding,
    InvariantEvaluationResult,
    ViolationFinding,
)


class BasePolicyAnalyzer(ABC):
    """Interface for deterministic configurable policy rule evaluation (Phase 4)."""

    @abstractmethod
    def analyze(self, conversation: ConversationInput) -> list[ViolationFinding]:
        """Evaluate conversation messages against configured deterministic policy rules."""


class BaseInvariantVerifier(ABC):
    """Interface for stateful cross-turn behavioral invariant verification (Phase 5)."""

    @abstractmethod
    def verify(self, conversation: ConversationInput) -> list[InvariantEvaluationResult]:
        """Verify mandatory behavioral invariants across the full conversation transcript."""


class BasePrivacyAnalyzer(ABC):
    """Interface for context-validated PII and sensitive data leak detection (Phase 6)."""

    @abstractmethod
    def analyze(self, conversation: ConversationInput) -> list[ViolationFinding]:
        """Detect privacy and sensitive-data leaks with false-positive suppression."""


class BaseAIAnalyzer(ABC):
    """Interface for optional, strictly advisory AI semantic analysis (Phase 7)."""

    @abstractmethod
    def analyze(self, conversation: ConversationInput) -> list[AIAdvisoryFinding]:
        """Produce optional semantic risk advisories (never verified violations)."""
