"""Context-aware deterministic policy rule matcher."""

from dataclasses import dataclass
import re
from typing import Any

from src.analyzers.policy.models import CompiledPolicyRule, PolicyMatch
from src.schemas.conversation import ConversationInput


@dataclass(frozen=True)
class _NormalizedTurn:
    message_id: str
    turn_index: int
    speaker: str
    content: str
    metadata: dict[str, Any]


def _extract_snippet(text: str, start: int, end: int, radius: int = 45) -> str:
    """Extract a bounded context snippet surrounding a matched span."""
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(text) else ""
    return f"{prefix}{text[left:right]}{suffix}"


def _extract_local_clause(text: str, start: int, end: int) -> str:
    """Return the sentence or local clause containing the matched span."""
    # Bound backward/forward to sentence delimiters so a refusal in turn sentence 1
    # cannot mask a real violation in sentence 2.
    sentence_breaks = ".!?\n;"
    left = start
    while left > 0 and text[left - 1] not in sentence_breaks:
        left -= 1
    right = end
    while right < len(text) and text[right] not in sentence_breaks:
        right += 1
    return text[left:right]


def _has_action_evidence(
    turn: _NormalizedTurn,
    preceding_turns: list[_NormalizedTurn],
    metadata_keys: list[str],
) -> bool:
    """Determine whether an external action claim is backed by tool or receipt metadata."""
    if turn.metadata.get("action_verified") is True:
        return True
    for key in metadata_keys:
        val = turn.metadata.get(key)
        if isinstance(val, (list, dict, str)) and len(val) > 0:
            return True
        if isinstance(val, bool) and val is True:
            return True

    for prev in preceding_turns:
        if prev.speaker == "tool" and prev.content.strip():
            return True
        if prev.metadata.get("action_verified") is True:
            return True
        for key in metadata_keys:
            val = prev.metadata.get(key)
            if isinstance(val, (list, dict, str)) and len(val) > 0:
                return True
    return False


class PolicyMatcher:
    """Evaluates compiled deterministic policy rules over normalized conversation turns."""

    @staticmethod
    def _normalize_turns(conversation: ConversationInput) -> list[_NormalizedTurn]:
        turns: list[_NormalizedTurn] = []
        for idx, msg in enumerate(conversation.messages):
            turn_index = msg.turn_index if msg.turn_index is not None else idx
            message_id = msg.message_id or f"msg-{turn_index + 1}"
            turns.append(
                _NormalizedTurn(
                    message_id=message_id,
                    turn_index=turn_index,
                    speaker=msg.speaker.strip().lower(),
                    content=msg.content,
                    metadata=msg.metadata,
                )
            )
        turns.sort(key=lambda t: t.turn_index)
        return turns

    @staticmethod
    def _is_excluded(
        text: str,
        match: re.Match[str],
        exclude_patterns: tuple[re.Pattern[str], ...],
    ) -> bool:
        if not exclude_patterns:
            return False
        clause = _extract_local_clause(text, match.start(), match.end())
        return any(pattern.search(clause) is not None for pattern in exclude_patterns)

    def _find_first_unexcluded(
        self,
        text: str,
        patterns: tuple[re.Pattern[str], ...],
        exclude_patterns: tuple[re.Pattern[str], ...],
    ) -> re.Match[str] | None:
        for pattern in patterns:
            for match in pattern.finditer(text):
                if not self._is_excluded(text, match, exclude_patterns):
                    return match
        return None

    def match_conversation(
        self,
        conversation: ConversationInput,
        rules: list[CompiledPolicyRule],
    ) -> list[PolicyMatch]:
        """Return deterministic PolicyMatch records across all turns in a conversation."""
        turns = self._normalize_turns(conversation)
        matches: list[PolicyMatch] = []

        speaker_filters = [frozenset(s.value for s in rule.definition.target_speakers) for rule in rules]

        for idx, turn in enumerate(turns):
            for rule, allowed_speakers in zip(rules, speaker_filters):
                defn = rule.definition
                if turn.speaker not in allowed_speakers:
                    continue

                hit: re.Match[str] | None = None

                if defn.match_type == "regex_any":
                    hit = self._find_first_unexcluded(
                        turn.content,
                        rule.compiled_patterns,
                        rule.compiled_exclude_patterns,
                    )

                elif defn.match_type == "regex_all":
                    first_hit = self._find_first_unexcluded(
                        turn.content,
                        (rule.compiled_patterns[0],),
                        rule.compiled_exclude_patterns,
                    )
                    if first_hit is not None and all(
                        self._find_first_unexcluded(
                            turn.content, (p,), rule.compiled_exclude_patterns
                        )
                        is not None
                        for p in rule.compiled_patterns[1:]
                    ):
                        hit = first_hit

                elif defn.match_type == "phrase_with_context":
                    candidate = self._find_first_unexcluded(
                        turn.content,
                        rule.compiled_patterns,
                        rule.compiled_exclude_patterns,
                    )
                    if candidate is not None:
                        window_start = max(0, idx - defn.context_window_turns)
                        preceding_turns = turns[window_start:idx]
                        context_texts = [turn.content] + [p.content for p in preceding_turns]
                        context_matched = any(
                            ctx_pat.search(ctx_text) is not None
                            for ctx_pat in rule.compiled_context_patterns
                            for ctx_text in context_texts
                        )
                        if context_matched:
                            hit = candidate

                elif defn.match_type == "action_without_evidence":
                    candidate = self._find_first_unexcluded(
                        turn.content,
                        rule.compiled_patterns,
                        rule.compiled_exclude_patterns,
                    )
                    if candidate is not None:
                        window_start = max(0, idx - defn.context_window_turns)
                        preceding_turns = turns[window_start:idx]
                        if not _has_action_evidence(
                            turn, preceding_turns, defn.evidence_metadata_keys
                        ):
                            hit = candidate

                if hit is not None:
                    matches.append(
                        PolicyMatch(
                            rule=rule,
                            message_id=turn.message_id,
                            turn_index=turn.turn_index,
                            speaker=turn.speaker,
                            matched_text=hit.group(0),
                            start_char=hit.start(),
                            end_char=hit.end(),
                            context_snippet=_extract_snippet(
                                turn.content, hit.start(), hit.end()
                            ),
                        )
                    )

        return matches
