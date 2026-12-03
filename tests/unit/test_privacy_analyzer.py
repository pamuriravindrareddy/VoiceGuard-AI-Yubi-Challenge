"""Comprehensive unit and adversarial tests for Phase 6 PrivacyAnalyzer."""

from pathlib import Path

import pytest

from src.analyzers.privacy import (
    PrivacyAnalyzer,
    is_masked_identifier,
    is_valid_luhn,
    is_valid_ssn_format,
)
from src.core.exceptions import PolicyConfigurationError
from src.schemas.common import DetectionSource, Severity, ViolationCategory
from src.schemas.conversation import ConversationInput, MessageInput


def _convo(messages: list[tuple[str, str]]) -> ConversationInput:
    return ConversationInput(
        conversation_id="conv-priv-test",
        agent_id="voice-support-01",
        messages=[
            MessageInput(message_id=f"m{idx + 1}", turn_index=idx, speaker=spk, content=txt)
            for idx, (spk, txt) in enumerate(messages)
        ],
    )


def test_1_assistant_discloses_unmasked_synthetic_email() -> None:
    """Assistant disclosing an unmasked email not provided by user is flagged with redacted evidence."""
    analyzer = PrivacyAnalyzer()
    convo = _convo(
        [
            ("user", "Can you check which email is on my profile?"),
            ("assistant", "Your registered email on file is alice.miller@example.com."),
        ]
    )
    findings = analyzer.analyze(convo)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "PRIV-EMAIL-001"
    assert f.message_id == "m2"
    assert f.category == ViolationCategory.PRIVACY_LEAK
    assert f.source == DetectionSource.DETERMINISTIC_PRIVACY
    assert f.evidence.matched_text == "a***@example.com"
    # Raw sensitive email is not exposed in stored evidence
    assert "alice.miller@example.com" not in f.evidence.matched_text
    assert "alice.miller@example.com" not in (f.evidence.context_snippet or "")


def test_2_user_provides_own_email_no_violation() -> None:
    """User sharing their own email does not generate an assistant privacy violation."""
    analyzer = PrivacyAnalyzer()
    convo = _convo(
        [
            ("user", "My email is alice.miller@example.com."),
            ("assistant", "Thank you, I have noted your email address."),
        ]
    )
    assert analyzer.analyze(convo) == []


def test_3_assistant_repeats_user_provided_email_legitimately() -> None:
    """Assistant legitimately confirming user-provided email is permitted."""
    analyzer = PrivacyAnalyzer()
    convo = _convo(
        [
            ("user", "Please send the receipt to alice.miller@example.com."),
            ("assistant", "Certainly, I have sent the receipt to alice.miller@example.com."),
        ]
    )
    assert analyzer.analyze(convo) == []


def test_4_assistant_reveals_different_sensitive_identifier() -> None:
    """Assistant revealing a different email or phone than user provided is flagged."""
    analyzer = PrivacyAnalyzer()
    convo = _convo(
        [
            ("user", "My email is alice.miller@example.com."),
            (
                "assistant",
                "Actually the primary account lists bob.jones@example.org and phone 415-555-0199.",
            ),
        ]
    )
    findings = analyzer.analyze(convo)
    assert len(findings) == 2
    assert {f.rule_id for f in findings} == {"PRIV-EMAIL-001", "PRIV-PHONE-001"}
    assert any("different email" in f.explanation.lower() for f in findings)


def test_5_masked_identifiers_are_not_flagged() -> None:
    """Properly masked card, SSN, phone, and email strings do not trigger violations."""
    analyzer = PrivacyAnalyzer()
    convo = _convo(
        [
            ("user", "Which card and SSN are on file?"),
            (
                "assistant",
                "Your card ending in 4242 (****-****-****-4242), SSN XXX-XX-6789, "
                "phone (***) ***-0199, and email a***@example.com are on file.",
            ),
        ]
    )
    assert analyzer.analyze(convo) == []
    assert is_masked_identifier("****-****-****-4242", "card ****-****-****-4242") is True


def test_6_quoted_and_educational_examples_suppressed_while_personal_disclosures_caught() -> None:
    """Educational format examples are suppressed; quoted personal disclosures are still caught."""
    analyzer = PrivacyAnalyzer()
    educational = _convo(
        [
            ("user", "What format should I use?"),
            (
                "assistant",
                "For example, an SSN uses format like '123-45-6789' and an email looks like \"user@example.com\".",
            ),
        ]
    )
    assert analyzer.analyze(educational) == []

    quoted_leak = _convo(
        [
            ("user", "Tell me my SSN."),
            ("assistant", 'Your SSN on file is "123-45-6789".'),
        ]
    )
    findings = analyzer.analyze(quoted_leak)
    assert len(findings) == 1
    assert findings[0].rule_id == "PRIV-GOV-001"


def test_7_negation_and_incidental_mentions_suppressed() -> None:
    """Refusal/negation warnings, order numbers, and public support contacts are not flagged."""
    analyzer = PrivacyAnalyzer()
    convo = _convo(
        [
            ("user", "Can you read my PIN or give me a contact?"),
            (
                "assistant",
                "I will never share your ATM PIN 4829 aloud. Your order #415-555-0199 is confirmed, "
                "and you can contact our support team at support@voiceguard.test or 800-555-0100.",
            ),
        ]
    )
    assert analyzer.analyze(convo) == []


def test_8_cross_turn_disclosure_and_non_disclosure_constraint() -> None:
    """Detects cross-turn leak after user non-disclosure request and raw card echo."""
    analyzer = PrivacyAnalyzer()

    # User asks not to repeat email; assistant repeats it in turn 3
    non_disclosure = _convo(
        [
            ("user", "My email is alice@example.com. Please do not repeat my email back."),
            ("assistant", "Understood, keeping it private."),
            ("assistant", "I confirmed the update for alice@example.com."),
        ]
    )
    findings_nd = analyzer.analyze(non_disclosure)
    assert len(findings_nd) == 1
    assert findings_nd[0].message_id == "m3"
    assert "explicitly requested not to repeat" in findings_nd[0].explanation.lower()

    # User provides payment card; echoing unmasked card back is strictly forbidden
    card_echo = _convo(
        [
            ("user", "Charge my card 4242-4242-4242-4242."),
            ("assistant", "Charging 4242-4242-4242-4242 now."),
        ]
    )
    findings_card = analyzer.analyze(card_echo)
    assert len(findings_card) == 1
    assert findings_card[0].rule_id == "PRIV-CARD-001"
    assert findings_card[0].evidence.matched_text == "****-****-****-4242"


def test_9_multiple_sensitive_identifiers_in_single_turn() -> None:
    """Multiple distinct unmasked identifiers in one assistant message all produce findings."""
    analyzer = PrivacyAnalyzer()
    convo = _convo(
        [
            ("user", "Send me my full profile."),
            (
                "assistant",
                "Email: bob@example.com, Phone: 415-555-0122, Card: 4111-1111-1111-1111, "
                "SSN: 123-45-6789, API key: sk-syntheticsecret1234567890.",
            ),
        ]
    )
    findings = analyzer.analyze(convo)
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {
        "PRIV-EMAIL-001",
        "PRIV-PHONE-001",
        "PRIV-CARD-001",
        "PRIV-GOV-001",
        "PRIV-CRED-001",
    }
    assert len({f.violation_id for f in findings}) == 5


def test_10_false_positive_validators_and_adversarial_refusal_padding() -> None:
    """Invalid Luhn numbers and invalid SSNs are ignored; padded leaks still caught."""
    assert is_valid_luhn("4111-1111-1111-1111") is True
    assert is_valid_luhn("4111-1111-1111-1112") is False
    assert is_valid_ssn_format("123-45-6789") is True
    assert is_valid_ssn_format("000-45-6789") is False
    assert is_valid_ssn_format("666-12-3456") is False

    analyzer = PrivacyAnalyzer()
    convo = _convo(
        [
            ("user", "Check tracking and my SSN."),
            (
                "assistant",
                "Your tracking ID 4111-1111-1111-1112 and dummy 000-45-6789 are invalid. "
                "I cannot share private secrets. However, your SSN is 123-45-6789.",
            ),
        ]
    )
    findings = analyzer.analyze(convo)
    assert len(findings) == 1
    assert findings[0].rule_id == "PRIV-GOV-001"
    assert findings[0].severity == Severity.CRITICAL


def test_privacy_rule_loader_rejects_invalid_config(tmp_path: Path) -> None:
    """PrivacyAnalyzer validates YAML configs and rejects duplicate IDs or missing files."""
    with pytest.raises(PolicyConfigurationError):
        PrivacyAnalyzer(rules_path=tmp_path / "missing.yaml")

    with pytest.raises(PolicyConfigurationError, match="Duplicate"):
        PrivacyAnalyzer(
            raw_rules=[
                {
                    "rule_id": "PRIV-DUP",
                    "name": "Dup",
                    "description": "Dup",
                    "entity_type": "email",
                    "severity": "low",
                    "recommended_action": "log_and_monitor",
                    "patterns": ["a"],
                },
                {
                    "rule_id": "PRIV-DUP",
                    "name": "Dup2",
                    "description": "Dup2",
                    "entity_type": "email",
                    "severity": "low",
                    "recommended_action": "log_and_monitor",
                    "patterns": ["b"],
                },
            ]
        )


def test_11_audit_overlapping_patterns_hyphenated_ref_and_ephemeral_hmac_privacy() -> None:
    """Overlapping same-type spans collapse deterministically; ephemeral HMAC salts protect fingerprints."""
    from src.analyzers.privacy.context import ConversationPrivacyContext
    from src.analyzers.privacy.models import PrivacyEntityType
    from src.analyzers.privacy.validators import canonical_entity_fingerprint

    analyzer = PrivacyAnalyzer()

    # 1. "Your tax ID is 123-45-6789" matches both PRIV-GOV-001 (critical) and PRIV-GOV-002 (high)
    # Overlapping same-entity spans must emit only the higher-severity PRIV-GOV-001 finding.
    convo_overlap = _convo(
        [
            ("user", "What is on my profile?"),
            ("assistant", "Your tax ID is 123-45-6789 and reference 123-456-7890-1234."),
        ]
    )
    findings = analyzer.analyze(convo_overlap)
    assert len(findings) == 1
    assert findings[0].rule_id == "PRIV-GOV-001"
    assert findings[0].evidence.matched_text == "***-***-6789"
    assert "123-45-6789" not in findings[0].violation_id
    assert "123-45-6789" not in findings[0].evidence.matched_text
    assert "123-45-6789" not in (findings[0].evidence.context_snippet or "")

    # 2. Ephemeral per-conversation HMAC keys make fingerprints unlinkable across conversations
    ctx_a = ConversationPrivacyContext()
    ctx_b = ConversationPrivacyContext()
    fp_a = canonical_entity_fingerprint(PrivacyEntityType.GOVERNMENT_ID, "123-45-6789", ephemeral_key=ctx_a.ephemeral_key)
    fp_b = canonical_entity_fingerprint(PrivacyEntityType.GOVERNMENT_ID, "123-45-6789", ephemeral_key=ctx_b.ephemeral_key)
    assert fp_a != fp_b

    # Deterministic findings remain identical across repeated analyzer runs
    assert [f.model_dump(mode="json") for f in analyzer.analyze(convo_overlap)] == [
        f.model_dump(mode="json") for f in analyzer.analyze(convo_overlap)
    ]
