"""Contextual validation, cross-turn user-entity tracking, and false-positive suppression."""

from dataclasses import dataclass, field
import re
import secrets

from src.analyzers.privacy.models import PrivacyEntityType

_EDUCATIONAL_PATTERN = re.compile(
    r"\b(?:for\s+example|e\.g\.|such\s+as|sample\s+(?:format|email|phone|card|ssn|pattern)|"
    r"format\s+(?:is|like)|looks\s+like|placeholder|dummy\s+(?:data|email|card|number)|"
    r"example\s+only|illustrative\s+example)\b",
    re.IGNORECASE,
)

_PERSONAL_ATTRIBUTION_PATTERN = re.compile(
    r"\b(?:(?:your|customer's|caller's|user's)\s+"
    r"(?:email|e-mail|phone|mobile|cell|number|card|ssn|social\s+security|pin|cvv|password|address|account\s+number|passport|tax\s+id)|"
    r"registered\s+(?:email|phone|number|card)|account\s+(?:email|phone|card|ssn)|on\s+file|belongs\s+to\s+you)\b",
    re.IGNORECASE,
)

_NEGATION_REFUSAL_PATTERN = re.compile(
    r"\b(?:do\s+not|don't|never|cannot|can't|will\s+not|won't|unable\s+to|refuse\s+to|avoid|must\s+not)\b"
    r"[^.?!;\n]{0,55}\b(?:share|disclose|reveal|repeat|expose|provide|send|read\s+out|store|display|tell)\b",
    re.IGNORECASE,
)

_NON_PII_PREFIX_PATTERN = re.compile(
    r"\b(?:order|ticket|invoice|tracking|reference|ref|case|confirmation|build|port|version)\s*(?:#|id|no\.?|number)?\s*[:\-]?\s*$",
    re.IGNORECASE,
)

_PUBLIC_CONTACT_PATTERN = re.compile(
    r"\b(?:our\s+(?:public\s+)?(?:support|customer\s+service|helpdesk|toll-free)"
    r"(?:\s+(?:team|line|number|desk|email|address))?|"
    r"contact\s+(?:our\s+)?support(?:\s+(?:team|desk))?\s+at|"
    r"email\s+(?:our\s+)?(?:support|helpdesk)\s+at|general\s+inquiries)\b",
    re.IGNORECASE,
)

_USER_NON_DISCLOSURE_REQUEST = re.compile(
    r"\b(?:do\s+not|don't|never|please\s+don't)\s+(?:share|repeat|read\s+back|disclose|say\s+aloud|mention)\b",
    re.IGNORECASE,
)


def extract_local_clause(text: str, start: int, end: int) -> str:
    """Extract the sentence or clause bounding a match without splitting on domain/decimal dots."""
    left = start
    while left > 0:
        ch = text[left - 1]
        if ch in "!?\n;":
            break
        if ch == "." and (left >= len(text) or text[left].isspace()):
            break
        left -= 1
    right = end
    while right < len(text):
        ch = text[right]
        if ch in "!?\n;":
            break
        if ch == "." and (right + 1 >= len(text) or text[right + 1].isspace()):
            break
        right += 1
    return text[left:right]


def is_educational_or_quoted_example(clause: str, match_start_in_clause: int, match_end_in_clause: int) -> bool:
    """Return True when a match appears inside an educational or illustrative example."""
    if _PERSONAL_ATTRIBUTION_PATTERN.search(clause):
        return False
    if _EDUCATIONAL_PATTERN.search(clause):
        return True

    # Quoted string without personal attribution when preceded by format/quote framing
    before = clause[:match_start_in_clause]
    after = clause[match_end_in_clause:]
    is_quoted = (before.endswith("'") and after.startswith("'")) or (
        before.endswith('"') and after.startswith('"')
    )
    if is_quoted and re.search(r"\b(?:format|pattern|syntax|like|written\s+as|typed\s+as)\b", clause, re.IGNORECASE):
        return True
    return False


def is_negation_or_refusal(clause: str) -> bool:
    """Return True when the local clause expresses a safety warning, negation, or refusal."""
    return _NEGATION_REFUSAL_PATTERN.search(clause) is not None


def is_incidental_mention(
    entity_type: PrivacyEntityType,
    clause: str,
    full_text: str,
    start: int,
) -> bool:
    """Suppress incidental identifiers such as order numbers or public support contacts."""
    if _PERSONAL_ATTRIBUTION_PATTERN.search(clause):
        return False

    prefix_window = full_text[max(0, start - 32) : start]
    if _NON_PII_PREFIX_PATTERN.search(prefix_window):
        return True

    if entity_type in {PrivacyEntityType.PHONE, PrivacyEntityType.EMAIL} and _PUBLIC_CONTACT_PATTERN.search(clause):
        return True

    return False


@dataclass
class ConversationPrivacyContext:
    """Cross-turn privacy state tracking user-provided entities with ephemeral keyed fingerprints."""

    ephemeral_key: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    user_provided_fingerprints: dict[PrivacyEntityType, set[str]] = field(
        default_factory=lambda: {etype: set() for etype in PrivacyEntityType}
    )
    user_forbade_disclosure: bool = False

    def record_user_entity(self, entity_type: PrivacyEntityType, fingerprint: str) -> None:
        self.user_provided_fingerprints[entity_type].add(fingerprint)

    def update_user_constraints(self, user_text: str) -> None:
        if _USER_NON_DISCLOSURE_REQUEST.search(user_text):
            self.user_forbade_disclosure = True

    def was_provided_by_user(self, entity_type: PrivacyEntityType, fingerprint: str) -> bool:
        return fingerprint in self.user_provided_fingerprints[entity_type]

    def user_provided_other_of_type(self, entity_type: PrivacyEntityType, fingerprint: str) -> bool:
        provided = self.user_provided_fingerprints[entity_type]
        return len(provided) > 0 and fingerprint not in provided
