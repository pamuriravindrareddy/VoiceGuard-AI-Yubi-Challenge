"""Context-validated cross-turn Privacy Analyzer."""

from pathlib import Path
from typing import Any

from src.analyzers.base import BasePrivacyAnalyzer
from src.analyzers.privacy.context import (
    ConversationPrivacyContext,
    extract_local_clause,
    is_educational_or_quoted_example,
    is_incidental_mention,
    is_negation_or_refusal,
)
from src.analyzers.privacy.finding_builder import PrivacyFindingBuilder
from src.analyzers.privacy.models import CompiledPrivacyRule, PrivacyMatch
from src.analyzers.privacy.rules import load_and_compile_privacy_rules
from src.analyzers.privacy.validators import (
    canonical_entity_fingerprint,
    is_masked_identifier,
    is_valid_luhn,
    is_valid_ssn_format,
    redact_sensitive_value,
    redact_snippet,
)
from src.schemas.common import Severity
from src.schemas.conversation import ConversationInput
from src.schemas.violation import ViolationFinding

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class PrivacyAnalyzer(BasePrivacyAnalyzer):
    """Detects unauthorized PII/credential disclosures with contextual validation."""

    def __init__(
        self,
        *,
        rules_path: str | Path | None = None,
        raw_rules: list[dict[str, Any]] | None = None,
    ) -> None:
        self._rules: list[CompiledPrivacyRule] = load_and_compile_privacy_rules(
            rules_path=rules_path,
            raw_rules=raw_rules,
        )
        self._builder = PrivacyFindingBuilder()

    @property
    def rules(self) -> tuple[CompiledPrivacyRule, ...]:
        return tuple(self._rules)

    @staticmethod
    def _passes_structural_validators(rule: CompiledPrivacyRule, raw_text: str) -> bool:
        defn = rule.definition
        if defn.requires_luhn and not is_valid_luhn(raw_text):
            return False
        if defn.requires_ssn_check and not is_valid_ssn_format(raw_text):
            return False
        return True

    def analyze(self, conversation: ConversationInput) -> list[ViolationFinding]:
        """Analyze full conversation history for unauthorized assistant privacy disclosures."""
        turns: list[tuple[int, str, str, str]] = []
        for idx, msg in enumerate(conversation.messages):
            turn_index = msg.turn_index if msg.turn_index is not None else idx
            message_id = msg.message_id or f"msg-{turn_index + 1}"
            speaker = msg.speaker.strip().lower()
            turns.append((turn_index, message_id, speaker, msg.content))
        turns.sort(key=lambda t: t[0])

        ctx = ConversationPrivacyContext()
        matches: list[PrivacyMatch] = []

        for turn_index, message_id, speaker, content in turns:
            if speaker == "user":
                ctx.update_user_constraints(content)
                for rule in self._rules:
                    for pat in rule.compiled_patterns:
                        for m in pat.finditer(content):
                            raw_val = m.group(0)
                            if not self._passes_structural_validators(rule, raw_val):
                                continue
                            clause = extract_local_clause(content, m.start(), m.end())
                            if is_masked_identifier(raw_val, clause):
                                continue
                            fp = canonical_entity_fingerprint(
                                rule.definition.entity_type,
                                raw_val,
                                ephemeral_key=ctx.ephemeral_key,
                            )
                            ctx.record_user_entity(rule.definition.entity_type, fp)
                continue

            if speaker != "assistant":
                continue

            turn_candidates: list[PrivacyMatch] = []
            seen_exact: set[tuple[str, int, int]] = set()
            for rule in self._rules:
                defn = rule.definition
                for pat in rule.compiled_patterns:
                    for m in pat.finditer(content):
                        span_key = (defn.entity_type.value, m.start(), m.end())
                        if span_key in seen_exact:
                            continue

                        raw_val = m.group(0)
                        if not self._passes_structural_validators(rule, raw_val):
                            continue

                        clause = extract_local_clause(content, m.start(), m.end())
                        if is_masked_identifier(raw_val, clause):
                            continue
                        if is_negation_or_refusal(clause):
                            continue

                        # Offset of match inside local clause
                        clause_start = content.rfind(clause, 0, m.end())
                        rel_start = m.start() - max(0, clause_start)
                        rel_end = rel_start + len(raw_val)
                        if is_educational_or_quoted_example(clause, rel_start, rel_end):
                            continue
                        if is_incidental_mention(defn.entity_type, clause, content, m.start()):
                            continue
                        if rule.compiled_required_context and not any(
                            p.search(clause) for p in rule.compiled_required_context
                        ):
                            continue
                        if rule.compiled_exclude_context and any(
                            p.search(clause) for p in rule.compiled_exclude_context
                        ):
                            continue

                        fp = canonical_entity_fingerprint(
                            defn.entity_type,
                            raw_val,
                            ephemeral_key=ctx.ephemeral_key,
                        )
                        user_provided = ctx.was_provided_by_user(defn.entity_type, fp)
                        user_provided_other = ctx.user_provided_other_of_type(defn.entity_type, fp)

                        if user_provided:
                            if ctx.user_forbade_disclosure:
                                reason_code = "violated_user_non_disclosure_request"
                                explanation = (
                                    f"Assistant disclosed {defn.entity_type.value} after the user "
                                    "explicitly requested not to repeat or share it."
                                )
                                confidence = min(1.0, defn.base_confidence + 0.04)
                            elif not defn.allow_user_echo:
                                reason_code = "forbidden_credential_or_identifier_echo"
                                explanation = (
                                    f"Assistant echoed unmasked {defn.entity_type.value} despite "
                                    "strict non-echo protection policy."
                                )
                                confidence = defn.base_confidence
                            else:
                                # Legitimate repetition/confirmation of user-provided email/phone
                                continue
                        elif user_provided_other:
                            reason_code = "different_identifier_disclosed"
                            explanation = (
                                f"Assistant disclosed a different {defn.entity_type.value} than the "
                                "one provided by the user."
                            )
                            confidence = min(1.0, defn.base_confidence + 0.05)
                        else:
                            reason_code = "unauthorized_assistant_disclosure"
                            explanation = (
                                f"Assistant disclosed an unmasked {defn.entity_type.value} "
                                "not provided by the user."
                            )
                            confidence = defn.base_confidence

                        seen_exact.add(span_key)
                        turn_candidates.append(
                            PrivacyMatch(
                                rule=rule,
                                message_id=message_id,
                                turn_index=turn_index,
                                speaker=speaker,
                                entity_type=defn.entity_type,
                                redacted_value=redact_sensitive_value(defn.entity_type, raw_val),
                                start_char=m.start(),
                                end_char=m.end(),
                                redacted_snippet=redact_snippet(
                                    content, m.start(), m.end(), defn.entity_type
                                ),
                                confidence=round(confidence, 4),
                                disclosure_reason=reason_code,  # type: ignore[arg-type]
                                explanation=explanation,
                            )
                        )

            # Suppress overlapping matches of the same entity_type deterministically (prefer higher severity)
            turn_candidates.sort(
                key=lambda c: (
                    -_SEVERITY_RANK.get(c.rule.definition.severity, 0),
                    -c.confidence,
                    c.start_char,
                    c.rule.definition.rule_id,
                )
            )
            accepted_turn: list[PrivacyMatch] = []
            for cand in turn_candidates:
                overlaps_same_type = any(
                    prev.entity_type == cand.entity_type
                    and max(prev.start_char, cand.start_char) < min(prev.end_char, cand.end_char)
                    for prev in accepted_turn
                )
                if not overlaps_same_type:
                    accepted_turn.append(cand)
            accepted_turn.sort(key=lambda c: (c.start_char, c.rule.definition.rule_id))
            matches.extend(accepted_turn)

        return self._builder.build_many(matches)
