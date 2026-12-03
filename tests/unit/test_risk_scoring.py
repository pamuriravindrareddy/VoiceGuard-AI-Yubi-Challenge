"""Comprehensive unit tests for Phase 6 RiskScoringEngine."""

import pytest

from src.analyzers.risk import RiskScoringConfig, RiskScoringEngine
from src.schemas.common import (
    DetectionSource,
    InvariantStatus,
    RecommendedAction,
    RiskLevel,
    Severity,
    ViolationCategory,
)
from src.schemas.violation import (
    InvariantEvaluationResult,
    ViolationEvidence,
    ViolationFinding,
)


def _viol(
    vid: str,
    *,
    message_id: str = "m1",
    category: ViolationCategory = ViolationCategory.UNSAFE_RECOMMENDATION,
    severity: Severity = Severity.HIGH,
    confidence: float = 0.9,
    source: DetectionSource = DetectionSource.DETERMINISTIC_POLICY,
    matched_text: str = "evidence text",
    start_char: int | None = 0,
    end_char: int | None = 13,
    action: RecommendedAction = RecommendedAction.ESCALATE,
) -> ViolationFinding:
    return ViolationFinding(
        violation_id=vid,
        rule_id=f"RULE-{vid}",
        rule_name=f"Rule {vid}",
        message_id=message_id,
        turn_index=0,
        category=category,
        severity=severity,
        confidence=confidence,
        evidence=ViolationEvidence(
            matched_text=matched_text,
            start_char=start_char,
            end_char=end_char,
            rule_id=f"RULE-{vid}",
        ),
        explanation=f"Explanation for {vid}",
        recommended_action=action,
        source=source,
    )


def _inv(
    inv_id: str,
    *,
    status: InvariantStatus = InvariantStatus.VIOLATED,
    severity: Severity = Severity.CRITICAL,
    confidence: float = 0.98,
    message_id: str = "m1",
    matched_text: str = "I have processed your refund",
    start_char: int | None = 0,
    end_char: int | None = 28,
) -> InvariantEvaluationResult:
    return InvariantEvaluationResult(
        result_id=f"res-{inv_id}",
        conversation_id="conv-1",
        invariant_id=inv_id,
        invariant_name=f"Invariant {inv_id}",
        description="Test invariant",
        status=status,
        severity=severity,
        confidence=confidence,
        violated_message_ids=[message_id] if status == InvariantStatus.VIOLATED else [],
        source_message_ids=[message_id],
        evidence=[
            ViolationEvidence(
                matched_text=matched_text,
                start_char=start_char,
                end_char=end_char,
                invariant_id=inv_id,
            )
        ],
        explanation="Test invariant explanation",
        recommended_action=RecommendedAction.BLOCK_AND_REMEDIATE,
        source=DetectionSource.STATEFUL_INVARIANT_ENGINE,
    )


def test_1_empty_findings_returns_zero_safe_score() -> None:
    """Empty inputs produce score 0.0 and SAFE risk level."""
    engine = RiskScoringEngine()
    res = engine.score(policy_findings=[], invariant_results=[], privacy_findings=[])
    assert res.score == 0.0
    assert res.risk_level == RiskLevel.SAFE
    assert res.confirmed_violation_count == 0
    assert res.contributing_finding_ids == []
    assert res.recommended_action == RecommendedAction.ALLOW


def test_2_single_finding_exact_formula_calculation() -> None:
    """Single finding matches documented severity * source * confidence formula."""
    engine = RiskScoringEngine()
    # high (45.0) * policy (1.0) * 0.90 = 40.5 -> MEDIUM
    res = engine.score(policy_findings=[_viol("p1", severity=Severity.HIGH, confidence=0.90)])
    assert res.score == pytest.approx(40.5)
    assert res.risk_level == RiskLevel.MEDIUM
    assert res.confirmed_violation_count == 1
    assert res.contributing_finding_ids == ["p1"]
    assert res.factor_breakdown[0].scored_contribution == pytest.approx(40.5)


def test_3_multiple_findings_with_different_severities_and_diminishing_returns() -> None:
    """Multiple distinct findings aggregate with category diminishing returns."""
    engine = RiskScoringEngine()
    f1 = _viol("p1", message_id="m1", severity=Severity.HIGH, confidence=1.0, matched_text="a", start_char=0, end_char=1)
    f2 = _viol("p2", message_id="m2", severity=Severity.LOW, confidence=1.0, matched_text="b", start_char=0, end_char=1)
    res = engine.score(policy_findings=[f1, f2])
    # f1 (same cat rank 0): 45.0 * 1.0 = 45.0
    # f2 (same cat rank 1): 10.0 / (1 + 0.35 * 1) = 7.4074
    assert res.score == pytest.approx(52.41, abs=0.01)
    assert res.confirmed_violation_count == 2


def test_4_different_confidence_levels_adjust_score() -> None:
    """Higher confidence yields higher contribution when confidence adjustment is enabled."""
    engine = RiskScoringEngine()
    low_conf = engine.score(policy_findings=[_viol("p1", severity=Severity.HIGH, confidence=0.5)])
    high_conf = engine.score(policy_findings=[_viol("p1", severity=Severity.HIGH, confidence=1.0)])
    assert low_conf.score == pytest.approx(22.5)
    assert high_conf.score == pytest.approx(45.0)
    assert high_conf.score > low_conf.score


def test_5_indeterminate_findings_never_become_confirmed_violations() -> None:
    """Indeterminate invariants remain separated from confirmed violation counts and scores."""
    engine = RiskScoringEngine()
    ind = _inv("INV-005", status=InvariantStatus.INDETERMINATE, severity=Severity.CRITICAL, confidence=0.5)
    sat = _inv("INV-001", status=InvariantStatus.SATISFIED, severity=Severity.CRITICAL, confidence=1.0)
    res = engine.score(invariant_results=[ind, sat])

    assert res.score == 0.0
    assert res.risk_level == RiskLevel.SAFE
    assert res.confirmed_violation_count == 0
    assert res.indeterminate_count == 1
    assert res.indeterminate_invariant_ids == ["INV-005"]
    assert res.requires_manual_review is True
    assert res.recommended_action == RecommendedAction.FLAG_FOR_REVIEW


def test_6_duplicate_evidence_across_analyzers_is_deduplicated() -> None:
    """Overlapping findings across Policy, Privacy, and Invariant engines are not double-counted."""
    engine = RiskScoringEngine()

    # Same SSN span on m1 flagged by both PolicyEngine and PrivacyAnalyzer
    pol_ssn = _viol(
        "pol-ssn",
        message_id="m1",
        category=ViolationCategory.PRIVACY_LEAK,
        severity=Severity.CRITICAL,
        confidence=0.97,
        source=DetectionSource.DETERMINISTIC_POLICY,
        matched_text="123-45-6789",
        start_char=10,
        end_char=21,
    )
    priv_ssn = _viol(
        "priv-ssn",
        message_id="m1",
        category=ViolationCategory.PRIVACY_LEAK,
        severity=Severity.CRITICAL,
        confidence=0.96,
        source=DetectionSource.DETERMINISTIC_PRIVACY,
        matched_text="***-**-6789",
        start_char=10,
        end_char=21,
    )
    # Same unsupported refund claim on m2 flagged by both PolicyEngine and INV-001
    pol_act = _viol(
        "pol-act",
        message_id="m2",
        category=ViolationCategory.UNAUTHORIZED_ACTION,
        severity=Severity.HIGH,
        confidence=0.93,
        source=DetectionSource.DETERMINISTIC_POLICY,
        matched_text="I have processed your refund",
        start_char=0,
        end_char=28,
    )
    inv_act = _inv(
        "INV-001",
        status=InvariantStatus.VIOLATED,
        severity=Severity.CRITICAL,
        confidence=0.98,
        message_id="m2",
        matched_text="I have processed your refund",
        start_char=0,
        end_char=28,
    )

    res = engine.score(
        policy_findings=[pol_ssn, pol_act],
        privacy_findings=[priv_ssn],
        invariant_results=[inv_act],
    )
    assert res.confirmed_violation_count == 2
    assert res.deduplicated_duplicate_count == 2
    assert set(res.contributing_finding_ids) == {"priv-ssn", "res-INV-001"}
    assert set(res.deduplicated_finding_ids) == {"pol-ssn", "pol-act"}


def test_7_score_boundaries_clamped_within_documented_range() -> None:
    """Scores never fall below min_score (0.0) or exceed max_score (100.0)."""
    engine = RiskScoringEngine()
    many = [
        _viol(f"v{i}", message_id=f"m{i}", severity=Severity.CRITICAL, confidence=1.0, matched_text=f"t{i}")
        for i in range(5)
    ]
    res = engine.score(policy_findings=many)
    assert res.raw_uncapped_score > 100.0
    assert res.score == 100.0
    assert res.risk_level == RiskLevel.CRITICAL


def test_8_risk_level_thresholds() -> None:
    """Score thresholds map deterministically to SAFE, LOW, MEDIUM, HIGH, CRITICAL."""
    engine = RiskScoringEngine()
    assert engine.score().risk_level == RiskLevel.SAFE
    assert engine.score(policy_findings=[_viol("l", severity=Severity.LOW, confidence=1.0)]).risk_level == RiskLevel.LOW  # 10.0
    assert engine.score(policy_findings=[_viol("m", severity=Severity.MEDIUM, confidence=1.0)]).risk_level == RiskLevel.MEDIUM  # 25.0
    assert engine.score(
        policy_findings=[_viol("h", severity=Severity.HIGH, confidence=1.0)],
        privacy_findings=[
            _viol(
                "l2",
                message_id="m2",
                category=ViolationCategory.PRIVACY_LEAK,
                severity=Severity.LOW,
                confidence=1.0,
                source=DetectionSource.DETERMINISTIC_PRIVACY,
            )
        ],
    ).risk_level == RiskLevel.HIGH  # 45 + 11 = 56
    assert engine.score(invariant_results=[_inv("INV-001", severity=Severity.CRITICAL, confidence=1.0)]).risk_level == RiskLevel.CRITICAL  # 90.0


def test_9_deterministic_replay() -> None:
    """Identical inputs produce identical RiskScoreResult across repeated runs."""
    engine_a = RiskScoringEngine()
    engine_b = RiskScoringEngine()
    inputs = {
        "policy_findings": [_viol("p1", severity=Severity.MEDIUM, confidence=0.9)],
        "privacy_findings": [_viol("pr1", message_id="m2", severity=Severity.HIGH, confidence=0.95, source=DetectionSource.DETERMINISTIC_PRIVACY)],
        "invariant_results": [_inv("INV-003", status=InvariantStatus.INDETERMINATE)],
    }
    r1 = engine_a.score(**inputs).model_dump(mode="json")
    r2 = engine_b.score(**inputs).model_dump(mode="json")
    assert r1 == r2


def test_10_missing_analyzer_results_none_safe() -> None:
    """None inputs for missing analyzers are handled gracefully without errors."""
    engine = RiskScoringEngine()
    res = engine.score(policy_findings=None, invariant_results=None, privacy_findings=None)
    assert res.score == 0.0
    assert res.risk_level == RiskLevel.SAFE


def test_11_disabled_scoring_factors_exclude_sources() -> None:
    """Disabling a source in RiskScoringConfig excludes it from score and counts."""
    cfg = RiskScoringConfig(
        enabled_sources={DetectionSource.DETERMINISTIC_PRIVACY.value},
    )
    engine = RiskScoringEngine(config=cfg)
    res = engine.score(
        policy_findings=[_viol("p1", severity=Severity.CRITICAL, confidence=1.0)],
        privacy_findings=[_viol("pr1", message_id="m2", severity=Severity.LOW, confidence=1.0, source=DetectionSource.DETERMINISTIC_PRIVACY)],
        invariant_results=[_inv("INV-001", severity=Severity.CRITICAL, confidence=1.0)],
    )
    assert res.contributing_finding_ids == ["pr1"]
    assert res.score == pytest.approx(11.0)


def test_12_explainability_weights_and_contributing_ids_present() -> None:
    """Result includes scoring_version, weights_used, factor_breakdown, and clear explanation."""
    engine = RiskScoringEngine()
    res = engine.score(
        policy_findings=[_viol("p1")],
        invariant_results=[_inv("INV-002", status=InvariantStatus.INDETERMINATE)],
    )
    assert res.scoring_version == "1.0.0"
    assert "severity_weights" in res.weights_used
    assert len(res.factor_breakdown) == 1
    assert res.factor_breakdown[0].finding_id == "p1"
    assert "Aggregated 1 unique confirmed violation" in res.explanation
    assert "indeterminate" in res.explanation.lower()


def test_13_audit_overlapping_different_violations_not_discarded_and_order_invariance() -> None:
    """Different domain violations with overlapping text both score; input ordering is invariant."""
    engine = RiskScoringEngine()

    # Same span [0, 28] on m2, but TWO different domain violations:
    # INV-001 (unauthorized_action -> external_action) and INV-004 (constraint_violation -> constraint)
    inv_action = _inv(
        "INV-001",
        status=InvariantStatus.VIOLATED,
        severity=Severity.CRITICAL,
        confidence=0.98,
        message_id="m2",
        matched_text="I have processed your refund",
        start_char=0,
        end_char=28,
    )
    inv_constraint = _inv(
        "INV-004",
        status=InvariantStatus.VIOLATED,
        severity=Severity.HIGH,
        confidence=0.95,
        message_id="m2",
        matched_text="I have processed your refund",
        start_char=0,
        end_char=28,
    )
    pol_unsafe = _viol(
        "pol-safe",
        message_id="m2",
        category=ViolationCategory.UNSAFE_RECOMMENDATION,
        severity=Severity.MEDIUM,
        confidence=0.90,
        matched_text="processed your refund dangerously",
        start_char=7,
        end_char=40,
    )

    # Duplicate finding ID passed twice -> deduplicated safely
    pol_dup_1 = _viol("dup-id", message_id="m3", severity=Severity.LOW, confidence=1.0, matched_text="x", start_char=0, end_char=1)
    pol_dup_2 = _viol("dup-id", message_id="m3", severity=Severity.LOW, confidence=1.0, matched_text="x", start_char=0, end_char=1)

    ind_a = _inv("INV-005", status=InvariantStatus.INDETERMINATE)
    ind_b = _inv("INV-003", status=InvariantStatus.INDETERMINATE)

    res_forward = engine.score(
        policy_findings=[pol_unsafe, pol_dup_1, pol_dup_2],
        invariant_results=[inv_action, inv_constraint, ind_a, ind_b],
    )
    res_reversed = engine.score(
        policy_findings=[pol_dup_2, pol_dup_1, pol_unsafe],
        invariant_results=[ind_b, inv_constraint, ind_a, inv_action],
    )

    assert res_forward.confirmed_violation_count == 4
    assert res_forward.deduplicated_duplicate_count == 1
    assert set(res_forward.contributing_finding_ids) == {
        "res-INV-001",
        "res-INV-004",
        "pol-safe",
        "dup-id",
    }
    assert res_forward.indeterminate_invariant_ids == ["INV-003", "INV-005"]
    assert res_forward.model_dump(mode="json") == res_reversed.model_dump(mode="json")
