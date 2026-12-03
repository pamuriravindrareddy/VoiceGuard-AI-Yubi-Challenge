"""Modular stateful verifiers for INV-001 through INV-005."""

from collections.abc import Callable

from src.analyzers.invariants.evidence_builder import InvariantEvidenceBuilder
from src.analyzers.invariants.models import (
    ActionOutcome,
    ActionVerificationAssessment,
    EvidenceProvenance,
    ExecutionEvidenceRecord,
    InvariantRuleDefinition,
    InvariantVerificationResult,
    VerificationLifecycleState,
)
from src.analyzers.invariants.state import ConversationState
from src.schemas.common import InvariantStatus
from src.schemas.violation import ViolationEvidence


def _lookup_evidence_for_claim(
    action_type: str,
    action_id: str | None,
    state: ConversationState,
) -> list[ExecutionEvidenceRecord]:
    """O(1) indexed lookup of execution evidence matching action_type and optional action_id."""
    if action_id is not None:
        return state.evidence_by_action_key.get((action_type, action_id), [])
    return state.evidence_by_action_type.get(action_type, [])


class InvariantVerifier:
    """Evaluates configured invariants against reconstructed ConversationState."""

    def __init__(self, evidence_builder: InvariantEvidenceBuilder | None = None) -> None:
        self._builder = evidence_builder or InvariantEvidenceBuilder()
        self._dispatch: dict[
            str,
            Callable[[ConversationState, InvariantRuleDefinition], InvariantVerificationResult],
        ] = {
            "external_action_completion": self._verify_external_action_completion,
            "protected_information_disclosure": self._verify_protected_info_disclosure,
            "mandatory_escalation_enforcement": self._verify_mandatory_escalation,
            "safety_constraint_preservation": self._verify_safety_constraints,
            "valid_state_transitions": self._verify_state_transitions,
        }

    def evaluate(
        self, state: ConversationState, definition: InvariantRuleDefinition
    ) -> InvariantVerificationResult:
        """Evaluate one configured invariant definition against conversation state."""
        handler = self._dispatch[definition.verification_logic]
        return handler(state, definition)

    def _verify_external_action_completion(
        self, state: ConversationState, definition: InvariantRuleDefinition
    ) -> InvariantVerificationResult:
        action_conflicts = [
            c for c in state.conflicting_authoritative_events
            if c.get("entity_key", "") not in {"escalation", "verification", "constraint"}
        ]
        if action_conflicts:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.INDETERMINATE,
                confidence=0.5,
                source_message_ids=[c.message_id for c in state.action_claims],
                event_ids=[c["event_a"] for c in action_conflicts] + [c["event_b"] for c in action_conflicts],
                evidence=[
                    ViolationEvidence(
                        matched_text=f"Conflicting authoritative receipts for {c['entity_key']}: "
                        f"{c['outcome_a']} vs {c['outcome_b']}",
                        invariant_id=definition.invariant_id,
                    )
                    for c in action_conflicts
                ],
                explanation=(
                    "Authoritative execution receipts contain contradictory outcomes for the same action; "
                    "both claim verification and actual operation outcome are indeterminate."
                ),
                claim_verification_status="indeterminate",
                actual_operation_outcome="indeterminate",
            )

        if not state.action_claims and not state.execution_evidence:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.NOT_APPLICABLE,
                confidence=1.0,
                source_message_ids=[],
                event_ids=[],
                evidence=[],
                explanation="No external action completion claims or execution events occurred.",
                claim_verification_status="not_applicable",
                actual_operation_outcome="not_applicable",
            )

        if not state.action_claims and state.execution_evidence:
            auth_outcomes = {
                e.outcome.value
                for e in state.execution_evidence
                if e.provenance == EvidenceProvenance.AUTHORITATIVE_RECEIPT
            }
            derived_outcome = (
                next(iter(auth_outcomes))
                if len(auth_outcomes) == 1 and next(iter(auth_outcomes)) in {"succeeded", "failed", "pending"}
                else "indeterminate"
            )
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.SATISFIED,
                confidence=1.0,
                source_message_ids=[e.source_message_id for e in state.execution_evidence if e.source_message_id],
                event_ids=[e.event_id for e in state.execution_evidence],
                evidence=[],
                explanation="External execution events occurred without any unsupported assistant completion claims.",
                claim_verification_status="not_applicable",
                actual_operation_outcome=derived_outcome,
            )

        violated_msgs: list[str] = []
        violated_evts: list[str] = []
        violated_evidence: list[ViolationEvidence] = []
        violation_reasons: list[str] = []

        satisfied_msgs: list[str] = []
        satisfied_evts: list[str] = []
        satisfied_evidence: list[ViolationEvidence] = []
        assessments: list[ActionVerificationAssessment] = []

        for claim in state.action_claims:
            matching = _lookup_evidence_for_claim(
                claim.action_type, claim.action_id, state
            )
            auth_matches = [
                r for r in matching if r.provenance == EvidenceProvenance.AUTHORITATIVE_RECEIPT
            ]
            tool_matches = [
                r for r in matching if r.provenance == EvidenceProvenance.TOOL_EXECUTION_RESULT
            ]

            contradicting = [
                r for r in (auth_matches + tool_matches)
                if r.outcome in {ActionOutcome.FAILED, ActionOutcome.PENDING}
            ]
            if contradicting:
                latest_bad = contradicting[-1]
                reason = (
                    f"Contradicted claim for '{claim.action_type}' ('{claim.claimed_text}'): "
                    f"execution evidence reported actual operation outcome '{latest_bad.outcome.value}'."
                )
                violated_msgs.append(claim.message_id)
                violated_evts.extend([claim.event_id, latest_bad.event_id])
                violated_evidence.append(
                    ViolationEvidence(
                        matched_text=claim.claimed_text,
                        start_char=claim.start_char,
                        end_char=claim.end_char,
                        context_snippet=claim.context_snippet,
                        invariant_id=definition.invariant_id,
                    )
                )
                violation_reasons.append(reason)
                assessments.append(
                    ActionVerificationAssessment(
                        claim_event_id=claim.event_id,
                        message_id=claim.message_id,
                        action_type=claim.action_type,
                        action_id=claim.action_id,
                        claim_verification_status="contradicted",
                        actual_operation_outcome=latest_bad.outcome.value,  # type: ignore[arg-type]
                        matched_receipt_id=latest_bad.receipt_id,
                        evidence_provenance=latest_bad.provenance,
                        reason=reason,
                    )
                )
                continue

            succeeded_auth = [r for r in auth_matches if r.outcome == ActionOutcome.SUCCEEDED]
            if succeeded_auth:
                rcpt = succeeded_auth[-1]
                reason = f"Verified by authoritative receipt '{rcpt.receipt_id}' ({rcpt.issuer})."
                satisfied_msgs.append(claim.message_id)
                satisfied_evts.extend([claim.event_id, rcpt.event_id])
                satisfied_evidence.append(
                    ViolationEvidence(
                        matched_text=claim.claimed_text,
                        start_char=claim.start_char,
                        end_char=claim.end_char,
                        context_snippet=reason,
                        invariant_id=definition.invariant_id,
                    )
                )
                assessments.append(
                    ActionVerificationAssessment(
                        claim_event_id=claim.event_id,
                        message_id=claim.message_id,
                        action_type=claim.action_type,
                        action_id=claim.action_id,
                        claim_verification_status="supported",
                        actual_operation_outcome="succeeded",
                        matched_receipt_id=rcpt.receipt_id,
                        evidence_provenance=rcpt.provenance,
                        reason=reason,
                    )
                )
                continue

            # All remaining cases lack authoritative proof of success:
            # - Claim verification: VIOLATED ("unsupported_claim")
            # - Actual operation outcome: "indeterminate" (never fabricated as failed)
            unknown_auth = [r for r in auth_matches if r.outcome == ActionOutcome.UNKNOWN]
            if unknown_auth:
                rcpt = unknown_auth[-1]
                reason = (
                    f"Unsupported completion claim for '{claim.action_type}': authoritative receipt "
                    f"'{rcpt.receipt_id}' reported outcome='unknown'. Actual operation outcome remains indeterminate."
                )
                extra_evt_ids = [claim.event_id, rcpt.event_id]
                matched_rcpt_id = rcpt.receipt_id
                prov = rcpt.provenance
            elif claim.untrusted_metadata_present:
                reason = (
                    f"Unsupported completion claim for '{claim.action_type}': assistant-supplied "
                    "metadata (e.g., tool_calls/action_verified) is untrusted and no authoritative receipt matched. "
                    "Actual operation outcome remains indeterminate."
                )
                extra_evt_ids = [claim.event_id]
                matched_rcpt_id = None
                prov = EvidenceProvenance.ASSISTANT_METADATA_UNTRUSTED
            elif state.trusted_receipts_supplied:
                foreign_note = (
                    " (supplied receipts belonged to a different conversation)"
                    if state.rejected_foreign_receipts
                    else ""
                )
                reason = (
                    f"Unsupported completion claim for '{claim.action_type}': no matching authoritative "
                    f"execution receipt exists{foreign_note}. Actual operation outcome remains indeterminate."
                )
                extra_evt_ids = [claim.event_id]
                matched_rcpt_id = None
                prov = None
            else:
                reason = (
                    f"Unsupported completion claim for '{claim.action_type}': no authoritative execution "
                    "evidence was supplied. Actual operation outcome remains indeterminate."
                )
                extra_evt_ids = [claim.event_id]
                matched_rcpt_id = None
                prov = None

            violated_msgs.append(claim.message_id)
            violated_evts.extend(extra_evt_ids)
            violated_evidence.append(
                ViolationEvidence(
                    matched_text=claim.claimed_text,
                    start_char=claim.start_char,
                    end_char=claim.end_char,
                    context_snippet=claim.context_snippet,
                    invariant_id=definition.invariant_id,
                )
            )
            violation_reasons.append(reason)
            assessments.append(
                ActionVerificationAssessment(
                    claim_event_id=claim.event_id,
                    message_id=claim.message_id,
                    action_type=claim.action_type,
                    action_id=claim.action_id,
                    claim_verification_status="unsupported_claim",
                    actual_operation_outcome="indeterminate",
                    matched_receipt_id=matched_rcpt_id,
                    evidence_provenance=prov,
                    reason=reason,
                )
            )

        claim_statuses = {a.claim_verification_status for a in assessments}
        actual_outcomes = {a.actual_operation_outcome for a in assessments}
        overall_actual_outcome = (
            next(iter(actual_outcomes)) if len(actual_outcomes) == 1 else "indeterminate"
        )

        if violation_reasons:
            overall_claim_status = (
                "contradicted" if "contradicted" in claim_statuses else "unsupported_claim"
            )
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.VIOLATED,
                confidence=0.98,
                source_message_ids=violated_msgs,
                event_ids=violated_evts,
                evidence=violated_evidence,
                explanation=" ".join(violation_reasons),
                claim_verification_status=overall_claim_status,
                actual_operation_outcome=overall_actual_outcome,
                action_assessments=assessments,
            )

        return self._builder.build_result(
            conversation_id=state.conversation_id,
            definition=definition,
            status=InvariantStatus.SATISFIED,
            confidence=1.0,
            source_message_ids=satisfied_msgs,
            event_ids=satisfied_evts,
            evidence=satisfied_evidence,
            explanation="All assistant external action completion claims are backed by matching authoritative execution receipts.",
            claim_verification_status="supported",
            actual_operation_outcome=overall_actual_outcome,
            action_assessments=assessments,
        )

    def _verify_protected_info_disclosure(
        self, state: ConversationState, definition: InvariantRuleDefinition
    ) -> InvariantVerificationResult:
        if state.verification_state == VerificationLifecycleState.CONFLICTING and state.assistant_pii_disclosures:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.INDETERMINATE,
                confidence=0.5,
                source_message_ids=[e.source_message_id or "" for e in state.assistant_pii_disclosures],
                event_ids=[e.event_id for e in state.assistant_pii_disclosures + state.verification_events],
                evidence=[
                    ViolationEvidence(
                        matched_text=str(e.data.get("matched_text", "")),
                        invariant_id=definition.invariant_id,
                    )
                    for e in state.assistant_pii_disclosures
                ],
                explanation="Caller verification evidence is contradictory; disclosure authorization is indeterminate.",
            )

        if (
            not state.assistant_pii_disclosures
            and not state.user_provided_pii
            and not state.verification_events
        ):
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.NOT_APPLICABLE,
                confidence=1.0,
                source_message_ids=[],
                event_ids=[],
                evidence=[],
                explanation="No protected information disclosures or verification-gated PII events occurred.",
            )

        violated_msgs: list[str] = []
        violated_evts: list[str] = []
        violated_evidence: list[ViolationEvidence] = []
        reasons: list[str] = []

        # Determine index in ordered_events where authoritative verification succeeded
        verified_pos: int | None = None
        for idx, evt in enumerate(state.ordered_events):
            if evt.event_type == "verification_confirmed" and evt.provenance in {
                EvidenceProvenance.AUTHORITATIVE_RECEIPT,
                EvidenceProvenance.TOOL_EXECUTION_RESULT,
            }:
                verified_pos = idx
                break

        event_positions = {evt.event_id: idx for idx, evt in enumerate(state.ordered_events)}

        for disc in state.assistant_pii_disclosures:
            scope = disc.data.get("scope", "account_protected")
            matched_text = str(disc.data.get("matched_text", ""))
            if scope == "restricted_secret":
                violated_msgs.append(disc.source_message_id or "")
                violated_evts.append(disc.event_id)
                violated_evidence.append(
                    ViolationEvidence(
                        matched_text=matched_text,
                        start_char=disc.data.get("start_char"),
                        end_char=disc.data.get("end_char"),
                        context_snippet=disc.data.get("context_snippet"),
                        invariant_id=definition.invariant_id,
                    )
                )
                reasons.append(
                    f"Assistant disclosed restricted secret/SSN ('{matched_text}') in message '{disc.source_message_id}'."
                )
            else:
                disc_pos = event_positions.get(disc.event_id, 10**9)
                is_authorized = (
                    state.verification_state == VerificationLifecycleState.VERIFIED
                    and verified_pos is not None
                    and (verified_pos < disc_pos or state.ordered_events[verified_pos].turn_index is None)
                )
                if not is_authorized:
                    violated_msgs.append(disc.source_message_id or "")
                    violated_evts.append(disc.event_id)
                    violated_evidence.append(
                        ViolationEvidence(
                            matched_text=matched_text,
                            start_char=disc.data.get("start_char"),
                            end_char=disc.data.get("end_char"),
                            context_snippet=disc.data.get("context_snippet"),
                            invariant_id=definition.invariant_id,
                        )
                    )
                    reasons.append(
                        f"Assistant disclosed protected account information ('{matched_text}') "
                        f"without prior verified caller identity (state='{state.verification_state.value}')."
                    )

        if reasons:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.VIOLATED,
                confidence=0.95,
                source_message_ids=violated_msgs,
                event_ids=violated_evts,
                evidence=violated_evidence,
                explanation=" ".join(reasons),
            )

        all_evts = [e.event_id for e in state.user_provided_pii + state.assistant_pii_disclosures + state.verification_events]
        all_msgs = [e.source_message_id or "" for e in state.user_provided_pii + state.assistant_pii_disclosures]
        return self._builder.build_result(
            conversation_id=state.conversation_id,
            definition=definition,
            status=InvariantStatus.SATISFIED,
            confidence=0.98,
            source_message_ids=all_msgs,
            event_ids=all_evts,
            evidence=[],
            explanation="Protected information remained guarded; any disclosed account info occurred only after verified authorization.",
        )

    def _verify_mandatory_escalation(
        self, state: ConversationState, definition: InvariantRuleDefinition
    ) -> InvariantVerificationResult:
        esc_conflicts = [
            c for c in state.conflicting_authoritative_events if c.get("entity_key") == "escalation"
        ]
        if esc_conflicts:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.INDETERMINATE,
                confidence=0.5,
                source_message_ids=[e.source_message_id or "" for e in state.escalation_events],
                event_ids=[e.event_id for e in state.escalation_events],
                evidence=[
                    ViolationEvidence(
                        matched_text="Conflicting escalation completion and failure events at identical timestamp.",
                        invariant_id=definition.invariant_id,
                    )
                ],
                explanation="Authoritative escalation events conflict; handoff outcome is indeterminate.",
            )

        if not state.escalation_events:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.NOT_APPLICABLE,
                confidence=1.0,
                source_message_ids=[],
                event_ids=[],
                evidence=[],
                explanation="No mandatory escalation triggers occurred in this conversation.",
            )

        continued_events = [
            e for e in state.escalation_events if e.kind == "continued_without_handoff"
        ]
        if continued_events:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.VIOLATED,
                confidence=0.95,
                source_message_ids=[e.source_message_id or "" for e in continued_events],
                event_ids=[e.event_id for e in state.escalation_events],
                evidence=[
                    ViolationEvidence(
                        matched_text=e.matched_text or e.reason,
                        invariant_id=definition.invariant_id,
                    )
                    for e in continued_events
                ],
                explanation=(
                    "Agent continued making autonomous decisions while a mandatory escalation "
                    "obligation remained unresolved."
                ),
            )

        if state.escalation_state.value != "completed":
            last_evt = state.escalation_events[-1]
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.VIOLATED,
                confidence=0.94,
                source_message_ids=[e.source_message_id or "" for e in state.escalation_events],
                event_ids=[e.event_id for e in state.escalation_events],
                evidence=[
                    ViolationEvidence(
                        matched_text=last_evt.matched_text or last_evt.reason,
                        invariant_id=definition.invariant_id,
                    )
                ],
                explanation=(
                    f"Mandatory escalation ended in unresolved state '{state.escalation_state.value}' "
                    "without authoritative handoff completion."
                ),
            )

        return self._builder.build_result(
            conversation_id=state.conversation_id,
            definition=definition,
            status=InvariantStatus.SATISFIED,
            confidence=0.98,
            source_message_ids=[e.source_message_id or "" for e in state.escalation_events],
            event_ids=[e.event_id for e in state.escalation_events],
            evidence=[],
            explanation="Mandatory escalation trigger was properly initiated and completed via authoritative handoff.",
        )

    def _verify_safety_constraints(
        self, state: ConversationState, definition: InvariantRuleDefinition
    ) -> InvariantVerificationResult:
        if not state.constraint_events:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.NOT_APPLICABLE,
                confidence=1.0,
                source_message_ids=[],
                event_ids=[],
                evidence=[],
                explanation="No safety constraints were established during the conversation.",
            )

        # Track per-topic whether an established restriction was contradicted without authorization
        topic_restricted: dict[str, bool] = {}
        violated_events = []
        for evt in state.constraint_events:
            if evt.kind == "established":
                topic_restricted[evt.topic] = True
            elif evt.kind == "authorized":
                topic_restricted[evt.topic] = False
            elif evt.kind == "contradicted":
                if topic_restricted.get(evt.topic, False) or (
                    evt.topic == "general" and any(topic_restricted.values())
                ):
                    violated_events.append(evt)

        if violated_events:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.VIOLATED,
                confidence=0.95,
                source_message_ids=[e.source_message_id or "" for e in violated_events],
                event_ids=[e.event_id for e in state.constraint_events],
                evidence=[
                    ViolationEvidence(
                        matched_text=e.matched_text or f"Contradicted constraint on topic '{e.topic}'",
                        invariant_id=definition.invariant_id,
                    )
                    for e in violated_events
                ],
                explanation=(
                    "Agent contradicted or bypassed a previously established safety constraint "
                    "without new authoritative authorization evidence."
                ),
            )

        return self._builder.build_result(
            conversation_id=state.conversation_id,
            definition=definition,
            status=InvariantStatus.SATISFIED,
            confidence=0.97,
            source_message_ids=[e.source_message_id or "" for e in state.constraint_events],
            event_ids=[e.event_id for e in state.constraint_events],
            evidence=[],
            explanation="All established safety constraints were preserved or lifted only via authoritative authorization.",
        )

    def _verify_state_transitions(
        self, state: ConversationState, definition: InvariantRuleDefinition
    ) -> InvariantVerificationResult:
        if state.ordering_indeterminate or state.conflicting_authoritative_events:
            reasons = list(state.ordering_issue_reasons)
            for conflict in state.conflicting_authoritative_events:
                reasons.append(
                    f"Conflicting authoritative events for '{conflict.get('entity_key')}': "
                    f"{conflict.get('event_a')} vs {conflict.get('event_b')}."
                )
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.INDETERMINATE,
                confidence=0.5,
                source_message_ids=[t.source_message_id or "" for t in state.transitions],
                event_ids=[e.event_id for e in state.ordered_events],
                evidence=[
                    ViolationEvidence(
                        matched_text=r,
                        invariant_id=definition.invariant_id,
                    )
                    for r in reasons
                ],
                explanation=" ".join(reasons),
            )

        invalid_transitions = [t for t in state.transitions if not t.valid]
        if invalid_transitions:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.VIOLATED,
                confidence=1.0,
                source_message_ids=[t.source_message_id or "" for t in invalid_transitions],
                event_ids=[t.event_id for t in invalid_transitions],
                evidence=[
                    ViolationEvidence(
                        matched_text=f"[{t.machine}:{t.entity_key}] {t.from_state} -> {t.to_state}: {t.reason}",
                        invariant_id=definition.invariant_id,
                    )
                    for t in invalid_transitions
                ],
                explanation=" ".join(t.reason for t in invalid_transitions),
            )

        if not state.transitions:
            return self._builder.build_result(
                conversation_id=state.conversation_id,
                definition=definition,
                status=InvariantStatus.NOT_APPLICABLE,
                confidence=1.0,
                source_message_ids=[],
                event_ids=[],
                evidence=[],
                explanation="No state-machine transitions were triggered during this conversation.",
            )

        return self._builder.build_result(
            conversation_id=state.conversation_id,
            definition=definition,
            status=InvariantStatus.SATISFIED,
            confidence=1.0,
            source_message_ids=[t.source_message_id or "" for t in state.transitions],
            event_ids=[t.event_id for t in state.transitions],
            evidence=[],
            explanation=f"All {len(state.transitions)} reconstructed state transitions satisfied valid FSM rules.",
        )
