"""Deterministic builder converting validated PrivacyMatch objects into ViolationFindings."""

import hashlib

from src.analyzers.privacy.models import PrivacyMatch
from src.schemas.common import DetectionSource
from src.schemas.violation import ViolationEvidence, ViolationFinding


class PrivacyFindingBuilder:
    """Constructs standardized, redacted ViolationFinding objects from privacy matches."""

    @staticmethod
    def _deterministic_finding_id(match: PrivacyMatch) -> str:
        raw_key = (
            f"{match.rule.definition.rule_id}|{match.message_id}|"
            f"{match.turn_index}|{match.start_char}|{match.end_char}|{match.redacted_value}"
        )
        digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]
        return f"priv-{digest}"

    def build(self, match: PrivacyMatch) -> ViolationFinding:
        """Build a standardized privacy ViolationFinding with redacted evidence."""
        defn = match.rule.definition
        return ViolationFinding(
            violation_id=self._deterministic_finding_id(match),
            rule_id=defn.rule_id,
            rule_name=defn.name,
            message_id=match.message_id,
            turn_index=match.turn_index,
            category=defn.category,
            severity=defn.severity,
            confidence=match.confidence,
            evidence=ViolationEvidence(
                matched_text=match.redacted_value,
                start_char=match.start_char,
                end_char=match.end_char,
                context_snippet=match.redacted_snippet,
                rule_id=defn.rule_id,
            ),
            explanation=match.explanation,
            recommended_action=defn.recommended_action,
            source=DetectionSource.DETERMINISTIC_PRIVACY,
        )

    def build_many(self, matches: list[PrivacyMatch]) -> list[ViolationFinding]:
        return [self.build(m) for m in matches]
