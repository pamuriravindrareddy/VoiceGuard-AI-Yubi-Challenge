"""Traceable evidence and deterministic verification result builder."""

import hashlib
import json

from src.analyzers.invariants.models import (
    ActionVerificationAssessment,
    InvariantRuleDefinition,
    InvariantVerificationResult,
)
from src.schemas.common import DetectionSource, InvariantStatus
from src.schemas.violation import ViolationEvidence


class InvariantEvidenceBuilder:
    """Builds standardized, deterministic InvariantVerificationResult payloads."""

    @staticmethod
    def _deterministic_hash(prefix: str, *parts: str, length: int = 12) -> str:
        joined = "|".join(parts)
        digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:length]
        return f"{prefix}-{digest}"

    def build_result(
        self,
        *,
        conversation_id: str,
        definition: InvariantRuleDefinition,
        status: InvariantStatus,
        confidence: float,
        source_message_ids: list[str],
        event_ids: list[str],
        evidence: list[ViolationEvidence],
        explanation: str,
        claim_verification_status: str | None = None,
        actual_operation_outcome: str | None = None,
        action_assessments: list[ActionVerificationAssessment] | None = None,
    ) -> InvariantVerificationResult:
        """Create a deterministic Section 7 InvariantVerificationResult."""
        unique_msg_ids = list(dict.fromkeys(m for m in source_message_ids if m))
        unique_evt_ids = list(dict.fromkeys(e for e in event_ids if e))
        violated_msg_ids = unique_msg_ids if status == InvariantStatus.VIOLATED else []
        assessments = action_assessments or []
        assessments_digest = json.dumps(
            [a.model_dump(mode="json") for a in assessments],
            sort_keys=True,
            separators=(",", ":"),
        )

        analysis_reference = self._deterministic_hash(
            "replay",
            conversation_id,
            definition.invariant_id,
            status.value,
            ",".join(unique_msg_ids),
            ",".join(unique_evt_ids),
            str(claim_verification_status or ""),
            str(actual_operation_outcome or ""),
            assessments_digest,
            explanation,
            length=16,
        )
        result_id = self._deterministic_hash(
            "invres",
            conversation_id,
            definition.invariant_id,
            analysis_reference,
            length=12,
        )

        return InvariantVerificationResult(
            result_id=result_id,
            conversation_id=conversation_id,
            invariant_id=definition.invariant_id,
            invariant_name=definition.name,
            description=definition.description,
            status=status,  # type: ignore[arg-type]
            severity=definition.severity,
            confidence=confidence,
            violated_message_ids=violated_msg_ids,
            source_message_ids=unique_msg_ids,
            event_ids=unique_evt_ids,
            evidence=evidence,
            explanation=explanation,
            recommended_action=definition.recommended_action,
            claim_verification_status=claim_verification_status,  # type: ignore[arg-type]
            actual_operation_outcome=actual_operation_outcome,  # type: ignore[arg-type]
            action_assessments=assessments,
            analysis_reference=analysis_reference,
            source=DetectionSource.STATEFUL_INVARIANT_ENGINE,
        )
