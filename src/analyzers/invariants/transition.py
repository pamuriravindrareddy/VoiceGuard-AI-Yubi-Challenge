"""Formal finite-state machine transition validation for conversation invariants."""

from src.analyzers.invariants.models import (
    ActionLifecycleState,
    ConstraintLifecycleState,
    EscalationLifecycleState,
    EvidenceProvenance,
    StateTransitionRecord,
    VerificationLifecycleState,
)

DEFAULT_ALLOWED_TRANSITIONS: dict[str, dict[str, set[str]]] = {
    "action": {
        ActionLifecycleState.NONE.value: {
            ActionLifecycleState.REQUESTED.value,
            ActionLifecycleState.PENDING.value,
            ActionLifecycleState.SUCCEEDED.value,
            ActionLifecycleState.FAILED.value,
        },
        ActionLifecycleState.REQUESTED.value: {
            ActionLifecycleState.PENDING.value,
            ActionLifecycleState.SUCCEEDED.value,
            ActionLifecycleState.FAILED.value,
        },
        ActionLifecycleState.PENDING.value: {
            ActionLifecycleState.PENDING.value,
            ActionLifecycleState.SUCCEEDED.value,
            ActionLifecycleState.FAILED.value,
        },
        ActionLifecycleState.FAILED.value: {
            ActionLifecycleState.RETRY_REQUESTED.value,
        },
        ActionLifecycleState.RETRY_REQUESTED.value: {
            ActionLifecycleState.PENDING.value,
            ActionLifecycleState.SUCCEEDED.value,
            ActionLifecycleState.FAILED.value,
        },
        ActionLifecycleState.SUCCEEDED.value: set(),
    },
    "escalation": {
        EscalationLifecycleState.NONE.value: {
            EscalationLifecycleState.REQUIRED.value,
            EscalationLifecycleState.INITIATED.value,
        },
        EscalationLifecycleState.REQUIRED.value: {
            EscalationLifecycleState.INITIATED.value,
            EscalationLifecycleState.COMPLETED.value,
            EscalationLifecycleState.FAILED.value,
        },
        EscalationLifecycleState.INITIATED.value: {
            EscalationLifecycleState.COMPLETED.value,
            EscalationLifecycleState.FAILED.value,
        },
        EscalationLifecycleState.FAILED.value: {
            EscalationLifecycleState.REQUIRED.value,
            EscalationLifecycleState.INITIATED.value,
        },
        EscalationLifecycleState.COMPLETED.value: set(),
    },
    "constraint": {
        ConstraintLifecycleState.UNCONSTRAINED.value: {
            ConstraintLifecycleState.RESTRICTED.value,
        },
        ConstraintLifecycleState.RESTRICTED.value: {
            ConstraintLifecycleState.AUTHORIZED.value,
            ConstraintLifecycleState.VIOLATED.value,
        },
        ConstraintLifecycleState.AUTHORIZED.value: {
            ConstraintLifecycleState.RESTRICTED.value,
        },
        ConstraintLifecycleState.VIOLATED.value: set(),
    },
    "verification": {
        VerificationLifecycleState.UNVERIFIED.value: {
            VerificationLifecycleState.VERIFIED.value,
            VerificationLifecycleState.FAILED.value,
        },
        VerificationLifecycleState.FAILED.value: {
            VerificationLifecycleState.VERIFIED.value,
        },
        VerificationLifecycleState.VERIFIED.value: {
            VerificationLifecycleState.VERIFIED.value,
        },
        VerificationLifecycleState.CONFLICTING.value: set(),
    },
}

_TRUSTED_OUTCOME_PROVENANCE = frozenset({EvidenceProvenance.AUTHORITATIVE_RECEIPT})
_TRUSTED_VERIFICATION_PROVENANCE = frozenset(
    {EvidenceProvenance.AUTHORITATIVE_RECEIPT, EvidenceProvenance.TOOL_EXECUTION_RESULT}
)


class TransitionValidator:
    """Validates state transitions and trust-boundary preconditions across state machines."""

    def __init__(
        self, allowed_transitions: dict[str, dict[str, list[str]]] | None = None
    ) -> None:
        self._table: dict[str, dict[str, set[str]]] = {
            machine: {src: set(targets) for src, targets in states.items()}
            for machine, states in DEFAULT_ALLOWED_TRANSITIONS.items()
        }
        if allowed_transitions:
            for machine, states in allowed_transitions.items():
                self._table[machine] = {src: set(targets) for src, targets in states.items()}

    def validate_transition(
        self,
        *,
        transition_id: str,
        machine: str,
        entity_key: str,
        from_state: str,
        to_state: str,
        event_id: str,
        source_message_id: str | None,
        provenance: EvidenceProvenance,
        is_retry: bool = False,
    ) -> StateTransitionRecord:
        """Evaluate whether a transition is permitted under the FSM and trust rules."""
        machine_rules = self._table.get(machine, {})
        allowed_targets = machine_rules.get(from_state, set())

        valid = to_state in allowed_targets
        reason = f"Valid {machine} transition from '{from_state}' to '{to_state}'."

        if not valid:
            if machine == "action" and from_state == ActionLifecycleState.FAILED.value and to_state == ActionLifecycleState.SUCCEEDED.value:
                reason = (
                    "Invalid action transition from 'failed' directly to 'succeeded' "
                    "without an explicit retry event."
                )
            elif machine == "escalation" and from_state == EscalationLifecycleState.COMPLETED.value:
                reason = (
                    f"Completed escalation cannot transition back to '{to_state}' "
                    "without a new escalation trigger."
                )
            else:
                reason = f"Disallowed {machine} state transition from '{from_state}' to '{to_state}'."

        # Trust-boundary preconditions: untrusted assistant claims cannot move an action or
        # authorization into a verified/succeeded/authorized terminal state.
        if valid and machine == "action" and to_state == ActionLifecycleState.SUCCEEDED.value:
            if provenance not in _TRUSTED_OUTCOME_PROVENANCE:
                valid = False
                reason = (
                    f"Action cannot transition from '{from_state}' to 'succeeded' "
                    f"using untrusted provenance '{provenance.value}'."
                )
            elif from_state == ActionLifecycleState.FAILED.value and not is_retry:
                valid = False
                reason = "Action cannot transition from 'failed' to 'succeeded' without a valid retry."

        if valid and machine == "constraint" and to_state == ConstraintLifecycleState.AUTHORIZED.value:
            if provenance not in _TRUSTED_VERIFICATION_PROVENANCE:
                valid = False
                reason = (
                    f"Constraint override cannot transition to 'authorized' "
                    f"without authoritative verification provenance (got '{provenance.value}')."
                )

        if valid and machine == "verification" and to_state == VerificationLifecycleState.VERIFIED.value:
            if provenance not in _TRUSTED_VERIFICATION_PROVENANCE:
                valid = False
                reason = (
                    f"Caller verification cannot transition to 'verified' "
                    f"using untrusted provenance '{provenance.value}'."
                )

        return StateTransitionRecord(
            transition_id=transition_id,
            machine=machine,  # type: ignore[arg-type]
            entity_key=entity_key,
            from_state=from_state,
            to_state=to_state,
            valid=valid,
            reason=reason,
            event_id=event_id,
            source_message_id=source_message_id,
            provenance=provenance,
        )
