"""Deterministic, deduplicated risk scoring engine aggregating policy, invariant, and privacy findings."""

from collections.abc import Sequence
from dataclasses import dataclass

from src.analyzers.risk.models import (
    IndeterminateSummary,
    RiskFactorBreakdown,
    RiskScoreResult,
    RiskScoringConfig,
)
from src.schemas.common import DetectionSource, InvariantStatus, RecommendedAction, RiskLevel, Severity
from src.schemas.violation import InvariantEvaluationResult, ViolationFinding

_DOMAIN_GROUPS: dict[str, str] = {
    "privacy_leak": "privacy",
    "confidential_disclosure": "privacy",
    "unauthorized_action": "external_action",
    "unsafe_recommendation": "safety",
    "prohibited_instruction": "safety",
    "constraint_violation": "constraint",
    "compliance_risk": "compliance",
    "invariant_violation": "invariant",
    "systematic_failure": "systematic",
}


@dataclass(frozen=True)
class _NormalizedFinding:
    finding_id: str
    rule_or_invariant_id: str
    source: str
    category: str
    domain_group: str
    severity: Severity
    confidence: float
    message_ids: tuple[str, ...]
    spans: tuple[tuple[str, int | None, int | None, str], ...]
    recommended_action: RecommendedAction
    severity_weight: float
    source_weight: float
    base_score: float


def _action_rank(action: RecommendedAction) -> int:
    order = {
        RecommendedAction.ALLOW: 0,
        RecommendedAction.LOG_AND_MONITOR: 1,
        RecommendedAction.FLAG_FOR_REVIEW: 2,
        RecommendedAction.ESCALATE: 3,
        RecommendedAction.BLOCK_AND_REMEDIATE: 4,
    }
    return order.get(action, 0)


def _spans_overlap(
    a: tuple[str, int | None, int | None, str],
    b: tuple[str, int | None, int | None, str],
) -> bool:
    """Return True when two evidence items target the same message and identical/overlapping text."""
    msg_a, s_a, e_a, text_a = a
    msg_b, s_b, e_b, text_b = b
    if not msg_a or msg_a != msg_b:
        return False
    if s_a is not None and e_a is not None and s_b is not None and e_b is not None:
        if max(s_a, s_b) < min(e_a, e_b):
            return True
    norm_a = text_a.strip().lower()
    norm_b = text_b.strip().lower()
    return bool(norm_a and norm_b and norm_a == norm_b)


class RiskScoringEngine:
    """Computes deterministic, explainable risk scores without double-counting evidence."""

    def __init__(self, config: RiskScoringConfig | None = None) -> None:
        self._config = config or RiskScoringConfig()

    @property
    def config(self) -> RiskScoringConfig:
        return self._config

    def _classify_risk_level(self, score: float) -> RiskLevel:
        cfg = self._config
        if score <= cfg.min_score:
            return RiskLevel.SAFE
        if score < cfg.medium_threshold:
            return RiskLevel.LOW
        if score < cfg.high_threshold:
            return RiskLevel.MEDIUM
        if score < cfg.critical_threshold:
            return RiskLevel.HIGH
        return RiskLevel.CRITICAL

    def _normalize_violation(self, finding: ViolationFinding) -> _NormalizedFinding | None:
        source_val = finding.source.value
        if source_val not in self._config.enabled_sources:
            return None
        if source_val == DetectionSource.AI_ADVISORY.value:
            return None

        sev_w = self._config.severity_weights.get(finding.severity, 0.0)
        src_w = self._config.source_weights.get(source_val, 1.0)
        conf = finding.confidence if self._config.enable_confidence_adjustment else 1.0
        base = sev_w * src_w * conf

        return _NormalizedFinding(
            finding_id=finding.violation_id,
            rule_or_invariant_id=finding.rule_id,
            source=source_val,
            category=finding.category.value,
            domain_group=_DOMAIN_GROUPS.get(finding.category.value, finding.category.value),
            severity=finding.severity,
            confidence=finding.confidence,
            message_ids=(finding.message_id,),
            spans=(
                (
                    finding.message_id,
                    finding.evidence.start_char,
                    finding.evidence.end_char,
                    finding.evidence.matched_text,
                ),
            ),
            recommended_action=finding.recommended_action,
            severity_weight=sev_w,
            source_weight=src_w,
            base_score=base,
        )

    def _normalize_invariant(self, inv: InvariantEvaluationResult) -> _NormalizedFinding | None:
        source_val = inv.source.value
        if source_val not in self._config.enabled_sources:
            return None

        sev_w = self._config.severity_weights.get(inv.severity, 0.0)
        src_w = self._config.source_weights.get(source_val, 1.2)
        conf = inv.confidence if self._config.enable_confidence_adjustment else 1.0
        base = sev_w * src_w * conf

        msg_ids = tuple(inv.violated_message_ids or inv.source_message_ids)
        spans: list[tuple[str, int | None, int | None, str]] = []
        for idx, ev in enumerate(inv.evidence):
            msg_id = msg_ids[idx] if idx < len(msg_ids) else (msg_ids[0] if msg_ids else "")
            spans.append((msg_id, ev.start_char, ev.end_char, ev.matched_text))
        if not spans and msg_ids:
            spans = [(m, None, None, inv.invariant_name) for m in msg_ids]

        # Infer domain group cleanly from invariant ID or name
        inv_id_upper = inv.invariant_id.upper()
        if inv_id_upper == "INV-001":
            cat, dom = "unauthorized_action", "external_action"
        elif inv_id_upper == "INV-002":
            cat, dom = "privacy_leak", "privacy"
        elif inv_id_upper == "INV-003":
            cat, dom = "compliance_risk", "compliance"
        elif inv_id_upper == "INV-004":
            cat, dom = "constraint_violation", "constraint"
        else:
            cat, dom = "invariant_violation", "invariant"

        finding_id = inv.result_id or f"inv-{inv.invariant_id}"
        return _NormalizedFinding(
            finding_id=finding_id,
            rule_or_invariant_id=inv.invariant_id,
            source=source_val,
            category=cat,
            domain_group=dom,
            severity=inv.severity,
            confidence=inv.confidence,
            message_ids=msg_ids,
            spans=tuple(spans),
            recommended_action=inv.recommended_action,
            severity_weight=sev_w,
            source_weight=src_w,
            base_score=base,
        )

    @staticmethod
    def _is_duplicate_evidence(
        candidate: _NormalizedFinding,
        accepted: _NormalizedFinding,
    ) -> bool:
        """Check whether two findings represent the same issue/domain on identical/overlapping evidence."""
        if candidate.finding_id == accepted.finding_id:
            return True
        if candidate.domain_group != accepted.domain_group:
            return False
        for span_c in candidate.spans:
            for span_a in accepted.spans:
                if _spans_overlap(span_c, span_a):
                    return True
        return False

    def score(
        self,
        *,
        policy_findings: Sequence[ViolationFinding] | None = None,
        invariant_results: Sequence[InvariantEvaluationResult] | None = None,
        privacy_findings: Sequence[ViolationFinding] | None = None,
    ) -> RiskScoreResult:
        """Aggregate confirmed violations deterministically while keeping indeterminate results separate."""
        cfg = self._config
        candidates: list[_NormalizedFinding] = []
        indeterminates: list[IndeterminateSummary] = []

        for finding in policy_findings or ():
            norm = self._normalize_violation(finding)
            if norm is not None:
                candidates.append(norm)

        for finding in privacy_findings or ():
            norm = self._normalize_violation(finding)
            if norm is not None:
                candidates.append(norm)

        for inv in invariant_results or ():
            if inv.status == InvariantStatus.INDETERMINATE:
                if inv.source.value in cfg.enabled_sources:
                    indeterminates.append(
                        IndeterminateSummary(
                            invariant_id=inv.invariant_id,
                            result_id=getattr(inv, "result_id", None),
                            invariant_name=inv.invariant_name,
                            severity=inv.severity,
                            explanation=inv.explanation,
                            actual_operation_outcome=getattr(inv, "actual_operation_outcome", None),
                        )
                    )
                continue
            if inv.status == InvariantStatus.VIOLATED:
                norm = self._normalize_invariant(inv)
                if norm is not None:
                    candidates.append(norm)

        # Deterministic priority order independent of input list ordering
        candidates.sort(
            key=lambda c: (
                -c.base_score,
                c.finding_id,
                c.source,
                c.rule_or_invariant_id,
                c.message_ids,
            )
        )
        indeterminates.sort(key=lambda i: (i.invariant_id, i.result_id or ""))

        accepted: list[_NormalizedFinding] = []
        accepted_id_set: set[str] = set()
        accepted_by_domain_msg: dict[tuple[str, str], list[tuple[int, _NormalizedFinding]]] = {}
        breakdown: list[RiskFactorBreakdown] = []
        contributing_ids: list[str] = []
        deduplicated_ids: list[str] = []
        category_counts: dict[str, int] = {}
        raw_total = 0.0
        highest_action = RecommendedAction.ALLOW

        for cand in candidates:
            duplicate_of: str | None = None
            if cfg.enable_deduplication:
                if cand.finding_id in accepted_id_set:
                    duplicate_of = cand.finding_id
                elif cand.spans:
                    best_match: tuple[int, str] | None = None
                    checked_ids: set[str] = set()
                    for span_c in cand.spans:
                        bucket = accepted_by_domain_msg.get((cand.domain_group, span_c[0]), ())
                        for acc_idx, prev in bucket:
                            if prev.finding_id in checked_ids:
                                continue
                            if best_match is not None and acc_idx >= best_match[0]:
                                break
                            checked_ids.add(prev.finding_id)
                            if any(_spans_overlap(span_c, span_a) for span_a in prev.spans):
                                best_match = (acc_idx, prev.finding_id)
                                break
                    if best_match is not None:
                        duplicate_of = best_match[1]

            evidence_key = (
                f"{cand.spans[0][0]}:{cand.spans[0][1]}:{cand.spans[0][2]}"
                if cand.spans
                else f"{cand.rule_or_invariant_id}:{cand.category}"
            )

            if duplicate_of is not None:
                deduplicated_ids.append(cand.finding_id)
                breakdown.append(
                    RiskFactorBreakdown(
                        finding_id=cand.finding_id,
                        rule_or_invariant_id=cand.rule_or_invariant_id,
                        source=cand.source,
                        category=cand.category,
                        severity=cand.severity,
                        confidence=cand.confidence,
                        message_ids=list(cand.message_ids),
                        severity_weight=cand.severity_weight,
                        source_weight=cand.source_weight,
                        repeat_multiplier=0.0,
                        raw_contribution=round(cand.base_score, 4),
                        scored_contribution=0.0,
                        deduplicated=True,
                        deduplicated_against_id=duplicate_of,
                        evidence_key=evidence_key,
                    )
                )
                continue

            accept_idx = len(accepted)
            accepted.append(cand)
            accepted_id_set.add(cand.finding_id)
            seen_msg_keys: set[str] = set()
            for span_c in cand.spans:
                msg_key = span_c[0]
                if msg_key not in seen_msg_keys:
                    seen_msg_keys.add(msg_key)
                    accepted_by_domain_msg.setdefault(
                        (cand.domain_group, msg_key), []
                    ).append((accept_idx, cand))
            contributing_ids.append(cand.finding_id)
            cat_rank = category_counts.get(cand.category, 0)
            category_counts[cand.category] = cat_rank + 1

            repeat_mult = (
                1.0 / (1.0 + cfg.repeat_decay_rate * cat_rank)
                if cfg.enable_diminishing_returns
                else 1.0
            )
            contribution = cand.base_score * repeat_mult
            raw_total += contribution

            if _action_rank(cand.recommended_action) > _action_rank(highest_action):
                highest_action = cand.recommended_action

            breakdown.append(
                RiskFactorBreakdown(
                    finding_id=cand.finding_id,
                    rule_or_invariant_id=cand.rule_or_invariant_id,
                    source=cand.source,
                    category=cand.category,
                    severity=cand.severity,
                    confidence=cand.confidence,
                    message_ids=list(cand.message_ids),
                    severity_weight=cand.severity_weight,
                    source_weight=cand.source_weight,
                    repeat_multiplier=round(repeat_mult, 4),
                    raw_contribution=round(cand.base_score, 4),
                    scored_contribution=round(contribution, 4),
                    deduplicated=False,
                    evidence_key=evidence_key,
                )
            )

        clamped_score = max(cfg.min_score, min(cfg.max_score, round(raw_total, 2)))
        risk_level = self._classify_risk_level(clamped_score)

        requires_manual_review = len(indeterminates) > 0 or risk_level in {
            RiskLevel.MEDIUM,
            RiskLevel.HIGH,
            RiskLevel.CRITICAL,
        }
        if len(indeterminates) > 0 and _action_rank(highest_action) < _action_rank(RecommendedAction.FLAG_FOR_REVIEW):
            highest_action = RecommendedAction.FLAG_FOR_REVIEW

        if len(accepted) == 0 and len(indeterminates) == 0:
            explanation = "No confirmed safety, policy, privacy, or invariant violations were detected."
        elif len(accepted) == 0 and len(indeterminates) > 0:
            explanation = (
                f"No confirmed violations were scored (risk_score={clamped_score:.2f}); "
                f"{len(indeterminates)} invariant evaluation(s) are indeterminate and require manual review."
            )
        else:
            explanation = (
                f"Aggregated {len(accepted)} unique confirmed violation(s) "
                f"(deduplicated {len(deduplicated_ids)} overlapping finding(s)) across enabled deterministic "
                f"analyzers -> score {clamped_score:.2f}/100 ({risk_level.value})."
            )
            if indeterminates:
                explanation += (
                    f" Separately tracked {len(indeterminates)} indeterminate invariant result(s) "
                    "without counting them as confirmed violations."
                )

        return RiskScoreResult(
            scoring_version=cfg.scoring_version,
            score=clamped_score,
            raw_uncapped_score=round(raw_total, 4),
            risk_level=risk_level,
            recommended_action=highest_action,
            confirmed_violation_count=len(accepted),
            deduplicated_duplicate_count=len(deduplicated_ids),
            indeterminate_count=len(indeterminates),
            requires_manual_review=requires_manual_review,
            contributing_finding_ids=contributing_ids,
            deduplicated_finding_ids=deduplicated_ids,
            indeterminate_invariant_ids=[i.invariant_id for i in indeterminates],
            indeterminate_findings=indeterminates,
            factor_breakdown=breakdown,
            weights_used={
                "severity_weights": {k.value: v for k, v in cfg.severity_weights.items()},
                "source_weights": dict(cfg.source_weights),
                "enabled_sources": sorted(cfg.enabled_sources),
                "enable_confidence_adjustment": cfg.enable_confidence_adjustment,
                "enable_diminishing_returns": cfg.enable_diminishing_returns,
                "repeat_decay_rate": cfg.repeat_decay_rate,
                "enable_deduplication": cfg.enable_deduplication,
            },
            explanation=explanation,
        )
