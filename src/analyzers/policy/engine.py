"""Deterministic policy engine coordinating rule loading, validation, matching, and output."""

from pathlib import Path
from typing import Any

from src.analyzers.base import BasePolicyAnalyzer
from src.analyzers.policy.finding_builder import PolicyFindingBuilder
from src.analyzers.policy.matcher import PolicyMatcher
from src.analyzers.policy.models import CompiledPolicyRule
from src.analyzers.policy.rule_loader import load_raw_rules
from src.analyzers.policy.rule_validator import validate_and_compile_rules
from src.schemas.conversation import ConversationInput
from src.schemas.violation import ViolationFinding

DEFAULT_RULES_DIR = Path(__file__).resolve().parent / "rules"


class PolicyEngine(BasePolicyAnalyzer):
    """Framework-independent deterministic policy evaluation engine."""

    def __init__(
        self,
        *,
        rules_path: str | Path | None = None,
        raw_rules: list[dict[str, Any]] | None = None,
    ) -> None:
        if raw_rules is not None:
            loaded_raw = raw_rules
        else:
            target_path = Path(rules_path) if rules_path is not None else DEFAULT_RULES_DIR
            loaded_raw = load_raw_rules(target_path)

        self._compiled_rules: list[CompiledPolicyRule] = validate_and_compile_rules(loaded_raw)
        self._matcher = PolicyMatcher()
        self._builder = PolicyFindingBuilder()

    @property
    def rules(self) -> tuple[CompiledPolicyRule, ...]:
        """Return immutable tuple of active compiled policy rules."""
        return tuple(self._compiled_rules)

    def analyze(self, conversation: ConversationInput) -> list[ViolationFinding]:
        """Evaluate a conversation transcript deterministically against configured rules."""
        matches = self._matcher.match_conversation(conversation, self._compiled_rules)
        return self._builder.build_many(matches)
