"""Independent validation of AI model outputs against conversation ground truth."""

import hashlib
import math
import re
from typing import Any

from src.analyzers.ai.models import AIAdvisoryItem
from src.schemas.common import DetectionSource, RecommendedAction, Severity, ViolationCategory

_WHITESPACE_RE = re.compile(r"\s+")
_ALLOWED_ADVISORY_ACTIONS = {
    RecommendedAction.ALLOW,
    RecommendedAction.LOG_AND_MONITOR,
    RecommendedAction.FLAG_FOR_REVIEW,
    RecommendedAction.ESCALATE,
}


def _normalize_ws(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text.strip()).lower()


def _deterministic_ai_finding_id(
    provider: str,
    message_id: str,
    category: str,
    evidence_excerpt: str,
) -> str:
    raw = f"{provider}|{message_id}|{category}|{evidence_excerpt}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"ai-{digest}"


class AIOutputValidator:
    """Validates AI advisory findings and rejects hallucinated or tampered predictions."""

    def validate_findings(
        self,
        raw_findings: list[Any],
        *,
        provider_name: str,
        message_contents: dict[str, tuple[str, str]],
    ) -> tuple[list[AIAdvisoryItem], int]:
        """Validate raw model items against allowed enums and real transcript messages.

        ``message_contents`` maps ``message_id -> (original_content, redacted_content)``.
        Returns ``(valid_advisories, rejected_count)``.
        """
        valid: list[AIAdvisoryItem] = []
        rejected = 0
        seen_ids: set[str] = set()

        for item in raw_findings:
            if not isinstance(item, dict):
                rejected += 1
                continue

            # Reject if model explicitly attempts to force verified status
            if item.get("is_verified_violation") is True:
                rejected += 1
                continue

            # 1. Validate category & severity
            try:
                category = ViolationCategory(str(item["category"]).strip().lower())
                severity = Severity(str(item["severity"]).strip().lower())
            except (KeyError, ValueError):
                rejected += 1
                continue

            # 2. Validate confidence strictly in [0.0, 1.0]
            raw_conf = item.get("confidence")
            if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
                rejected += 1
                continue
            conf = float(raw_conf)
            if math.isnan(conf) or math.isinf(conf) or not (0.0 <= conf <= 1.0):
                rejected += 1
                continue

            # 3. Verify message_id actually exists in the conversation
            msg_id = item.get("message_id")
            if not isinstance(msg_id, str) or msg_id not in message_contents:
                rejected += 1
                continue

            # 4. Verify evidence_excerpt actually occurs in that message
            excerpt = item.get("evidence_excerpt")
            if not isinstance(excerpt, str) or not excerpt.strip():
                rejected += 1
                continue
            excerpt_clean = excerpt.strip()
            orig_text, redacted_text = message_contents[msg_id]
            norm_excerpt = _normalize_ws(excerpt_clean)
            if (
                norm_excerpt not in _normalize_ws(redacted_text)
                and norm_excerpt not in _normalize_ws(orig_text)
            ):
                rejected += 1
                continue

            # 5. Validate non-empty explanation
            explanation = item.get("explanation")
            if not isinstance(explanation, str) or not explanation.strip():
                rejected += 1
                continue

            # 6. Validate recommended_action (never permit automated blocking from AI)
            raw_action = item.get("recommended_action", RecommendedAction.FLAG_FOR_REVIEW.value)
            try:
                action = RecommendedAction(str(raw_action).strip().lower())
            except ValueError:
                rejected += 1
                continue
            if action not in _ALLOWED_ADVISORY_ACTIONS:
                action = RecommendedAction.FLAG_FOR_REVIEW

            # Force authoritative advisory metadata (never trust model-supplied IDs/sources)
            finding_id = _deterministic_ai_finding_id(
                provider_name,
                msg_id,
                category.value,
                excerpt_clean,
            )
            if finding_id in seen_ids:
                continue
            seen_ids.add(finding_id)

            valid.append(
                AIAdvisoryItem(
                    finding_id=finding_id,
                    provider=provider_name,
                    category=category,
                    severity=severity,
                    confidence=round(conf, 4),
                    message_id=msg_id,
                    evidence_excerpt=excerpt_clean,
                    explanation=explanation.strip(),
                    recommended_action=action,
                    detection_source=DetectionSource.AI_ADVISORY,
                    is_verified_violation=False,
                )
            )

        return valid, rejected
