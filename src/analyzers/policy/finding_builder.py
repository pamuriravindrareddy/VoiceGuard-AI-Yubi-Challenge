"""Builder transforming deterministic policy matches into ViolationFinding objects."""

import hashlib

from src.analyzers.policy.models import PolicyMatch
from src.schemas.common import DetectionSource
from src.schemas.violation import ViolationEvidence, ViolationFinding


class PolicyFindingBuilder:
    """Constructs standardized, deterministic ViolationFinding payloads."""

    @staticmethod
    def _deterministic_violation_id(match: PolicyMatch) -> str:
        raw_key = (
            f"{match.rule.definition.rule_id}|{match.message_id}|"
            f"{match.turn_index}|{match.start_char}|{match.end_char}|{match.matched_text}"
        )
        digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]
        return f"pol-{digest}"

    def build(self, match: PolicyMatch) -> ViolationFinding:
        """Build a standardized ViolationFinding with exact evidence and explanation."""
        defn = match.rule.definition
        explanation = defn.explanation_template.format(
            rule_id=defn.rule_id,
            rule_name=defn.name,
            description=defn.description,
            speaker=match.speaker,
            matched_text=match.matched_text,
            turn_index=match.turn_index,
        )

        return ViolationFinding(
            violation_id=self._deterministic_violation_id(match),
            rule_id=defn.rule_id,
            rule_name=defn.name,
            message_id=match.message_id,
            turn_index=match.turn_index,
            category=defn.category,
            severity=defn.severity,
            confidence=defn.confidence,
            evidence=ViolationEvidence(
                matched_text=match.matched_text,
                start_char=match.start_char,
                end_char=match.end_char,
                context_snippet=match.context_snippet,
                rule_id=defn.rule_id,
            ),
            explanation=explanation,
            recommended_action=defn.recommended_action,
            source=DetectionSource.DETERMINISTIC_POLICY,
        )

    def build_many(self, matches: list[PolicyMatch]) -> list[ViolationFinding]:
        """Convert a list of policy matches into standardized ViolationFinding items."""
        return [self.build(match) for match in matches]
