"""Stateful Invariant Verification Engine coordinating loading, state reconstruction, and evaluation."""

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from src.analyzers.base import BaseInvariantVerifier
from src.analyzers.invariants.evidence_builder import InvariantEvidenceBuilder
from src.analyzers.invariants.invariant_loader import load_raw_invariants
from src.analyzers.invariants.invariant_validator import validate_invariants
from src.analyzers.invariants.models import (
    ConversationEvent,
    InvariantRuleDefinition,
    InvariantVerificationResult,
    TrustedExecutionReceipt,
)
from src.analyzers.invariants.state import ConversationState, StateManager
from src.analyzers.invariants.transition import TransitionValidator
from src.analyzers.invariants.verifier import InvariantVerifier
from src.schemas.conversation import ConversationInput

DEFAULT_INVARIANTS_DIR = Path(__file__).resolve().parent / "rules"


class InvariantEngine(BaseInvariantVerifier):
    """Framework-independent deterministic stateful invariant verification engine."""

    def __init__(
        self,
        *,
        invariants_path: str | Path | None = None,
        raw_invariants: list[dict[str, Any]] | None = None,
    ) -> None:
        if raw_invariants is not None:
            loaded = raw_invariants
        else:
            target = Path(invariants_path) if invariants_path is not None else DEFAULT_INVARIANTS_DIR
            loaded = load_raw_invariants(target)

        self._definitions: list[InvariantRuleDefinition] = validate_invariants(loaded)

        # Extract configurable transition rules if defined on INV-005 (or any transition invariant)
        merged_transitions: dict[str, dict[str, list[str]]] = {}
        for defn in self._definitions:
            if defn.allowed_transitions:
                merged_transitions.update(defn.allowed_transitions)

        self._transition_validator = TransitionValidator(merged_transitions or None)
        self._state_manager = StateManager(self._transition_validator)
        self._evidence_builder = InvariantEvidenceBuilder()
        self._verifier = InvariantVerifier(self._evidence_builder)

    @property
    def definitions(self) -> tuple[InvariantRuleDefinition, ...]:
        """Return active validated invariant definitions."""
        return tuple(self._definitions)

    def reconstruct_state(
        self,
        conversation: ConversationInput,
        *,
        trusted_evidence: Sequence[TrustedExecutionReceipt] | None = None,
        extra_events: Sequence[ConversationEvent] | None = None,
    ) -> ConversationState:
        """Reconstruct deterministic conversation state without mutating engine internals."""
        return self._state_manager.reconstruct_state(
            conversation,
            trusted_evidence=trusted_evidence,
            extra_events=extra_events,
        )

    def verify(
        self,
        conversation: ConversationInput,
        trusted_evidence: Sequence[TrustedExecutionReceipt] | None = None,
        extra_events: Sequence[ConversationEvent] | None = None,
    ) -> list[InvariantVerificationResult]:
        """Verify all enabled invariants over the full reconstructed conversation state."""
        state = self.reconstruct_state(
            conversation,
            trusted_evidence=trusted_evidence,
            extra_events=extra_events,
        )
        return [self._verifier.evaluate(state, definition) for definition in self._definitions]
