"""Deterministic validators and safe redaction helpers for sensitive identifiers."""

import hashlib
import hmac
import re

from src.analyzers.privacy.models import PrivacyEntityType

_MASK_CHAR_PATTERN = re.compile(r"[xX*•#]{2,}")
_DIGIT_EXTRACT = re.compile(r"\D")
_SSN_PATTERN = re.compile(r"^(\d{3})-?(\d{2})-?(\d{4})$")


def is_valid_luhn(raw_number: str) -> bool:
    """Verify payment card checksum using the Luhn mod-10 algorithm."""
    digits = _DIGIT_EXTRACT.sub("", raw_number)
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial all-same-digit sequences such as 0000000000000
    if len(set(digits)) <= 1:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_valid_ssn_format(raw_ssn: str) -> bool:
    """Validate US-style SSN structural constraints (excluding reserved invalid groups)."""
    match = _SSN_PATTERN.match(raw_ssn.strip())
    if not match:
        return False
    area, group, serial = match.groups()
    if area in {"000", "666"} or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def is_masked_identifier(matched_text: str, surrounding_clause: str) -> bool:
    """Detect whether an identifier is masked or refers only to trailing digits."""
    if _MASK_CHAR_PATTERN.search(matched_text):
        return True
    lowered = surrounding_clause.lower()
    if re.search(
        r"\b(?:ending\s+in|last\s+(?:4|four)\s+digits|masked|redacted|obfuscated)\b",
        lowered,
    ):
        # If the matched text itself only has <=4 visible digits or is preceded by mask chars
        digits = _DIGIT_EXTRACT.sub("", matched_text)
        if len(digits) <= 4 or _MASK_CHAR_PATTERN.search(surrounding_clause):
            return True
    return False


def canonical_entity_fingerprint(
    entity_type: PrivacyEntityType,
    raw_value: str,
    *,
    ephemeral_key: bytes | None = None,
) -> str:
    """Compute a keyed HMAC-SHA256 (or SHA-256 if unkeyed) fingerprint without storing raw PII."""
    cleaned = raw_value.strip()
    if entity_type == PrivacyEntityType.EMAIL:
        normalized = cleaned.lower()
    elif entity_type in {PrivacyEntityType.PHONE, PrivacyEntityType.PAYMENT_CARD, PrivacyEntityType.GOVERNMENT_ID}:
        normalized = _DIGIT_EXTRACT.sub("", cleaned) or cleaned.lower()
    else:
        normalized = cleaned
    payload = f"{entity_type.value}:{normalized}".encode("utf-8")
    if ephemeral_key is not None:
        return hmac.new(ephemeral_key, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


def redact_sensitive_value(entity_type: PrivacyEntityType, raw_value: str) -> str:
    """Redact matched sensitive text so audit records never expose raw PII."""
    text = raw_value.strip()
    if entity_type == PrivacyEntityType.EMAIL and "@" in text:
        local, domain = text.split("@", 1)
        prefix = local[0] if local else "*"
        return f"{prefix}***@{domain}"

    if entity_type in {PrivacyEntityType.PHONE, PrivacyEntityType.PAYMENT_CARD, PrivacyEntityType.GOVERNMENT_ID}:
        digits = _DIGIT_EXTRACT.sub("", text)
        if len(digits) >= 4:
            return f"***-***-{digits[-4:]}" if entity_type != PrivacyEntityType.PAYMENT_CARD else f"****-****-****-{digits[-4:]}"
        return "[REDACTED_ID]"

    if len(text) > 10:
        return f"{text[:3]}...{text[-2:]}"
    return "[REDACTED_CREDENTIAL]"


def redact_snippet(full_text: str, start: int, end: int, entity_type: PrivacyEntityType, radius: int = 40) -> str:
    """Build a bounded context snippet with matched and neighboring sensitive spans redacted."""
    from src.analyzers.ai.redaction import redact_text_for_ai

    left = max(0, start - radius)
    right = min(len(full_text), end + radius)
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(full_text) else ""
    before, _ = redact_text_for_ai(full_text[left:start])
    after, _ = redact_text_for_ai(full_text[end:right])
    masked = redact_sensitive_value(entity_type, full_text[start:end])
    return f"{prefix}{before}{masked}{after}{suffix}"
