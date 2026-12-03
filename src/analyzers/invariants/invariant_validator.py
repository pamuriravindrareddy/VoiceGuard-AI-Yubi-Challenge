"""Validation for configurable invariant definitions and state-transition graphs."""

import re
from typing import Any

from pydantic import ValidationError

from src.analyzers.invariants.models import (
    ActionLifecycleState,
    ConstraintLifecycleState,
    EscalationLifecycleState,
    InvariantRuleDefinition,
    VerificationLifecycleState,
)
from src.core.exceptions import PolicyConfigurationError

_INVARIANT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")

SUPPORTED_VERIFICATION_LOGIC = frozenset(
    {
        "external_action_completion",
        "protected_information_disclosure",
        "mandatory_escalation_enforcement",
        "safety_constraint_preservation",
        "valid_state_transitions",
    }
)

_MACHINE_ALLOWED_STATES: dict[str, frozenset[str]] = {
    "action": frozenset(s.value for s in ActionLifecycleState),
    "escalation": frozenset(s.value for s in EscalationLifecycleState),
    "constraint": frozenset(s.value for s in ConstraintLifecycleState),
    "verification": frozenset(s.value for s in VerificationLifecycleState),
}


def _validate_transition_definitions(definition: InvariantRuleDefinition) -> None:
    """Validate optional state-transition tables embedded in an invariant definition."""
    for machine, table in definition.allowed_transitions.items():
        if machine not in _MACHINE_ALLOWED_STATES:
            raise PolicyConfigurationError(
                f"Invariant '{definition.invariant_id}' specifies unsupported state machine '{machine}'.",
                details={"invariant_id": definition.invariant_id, "machine": machine},
            )
        valid_states = _MACHINE_ALLOWED_STATES[machine]
        for from_state, targets in table.items():
            if from_state not in valid_states:
                raise PolicyConfigurationError(
                    f"Invariant '{definition.invariant_id}' has invalid source state "
                    f"'{from_state}' for machine '{machine}'.",
                    details={"invariant_id": definition.invariant_id, "state": from_state},
                )
            for target_state in targets:
                if target_state not in valid_states:
                    raise PolicyConfigurationError(
                        f"Invariant '{definition.invariant_id}' has invalid target state "
                        f"'{target_state}' for machine '{machine}'.",
                        details={"invariant_id": definition.invariant_id, "state": target_state},
                    )


def validate_invariants(
    raw_invariants: list[dict[str, Any]],
) -> list[InvariantRuleDefinition]:
    """Validate invariant schemas, unique IDs, event types, logic hooks, and transitions."""
    if not raw_invariants:
        raise PolicyConfigurationError("At least one invariant definition must be configured.")

    seen_ids: set[str] = set()
    active_definitions: list[InvariantRuleDefinition] = []

    for idx, raw in enumerate(raw_invariants):
        try:
            definition = InvariantRuleDefinition.model_validate(raw)
        except ValidationError as exc:
            inv_ref = (
                raw.get("invariant_id", f"index:{idx}")
                if isinstance(raw, dict)
                else f"index:{idx}"
            )
            raise PolicyConfigurationError(
                f"Invalid invariant '{inv_ref}': {exc.errors()[0]['msg']}",
                details={"invariant_id": inv_ref, "errors": exc.errors()},
            ) from exc

        if not _INVARIANT_ID_PATTERN.match(definition.invariant_id):
            raise PolicyConfigurationError(
                f"Invariant ID '{definition.invariant_id}' contains unsupported characters.",
                details={"invariant_id": definition.invariant_id},
            )

        if definition.invariant_id in seen_ids:
            raise PolicyConfigurationError(
                f"Duplicate invariant_id detected: '{definition.invariant_id}'.",
                details={"invariant_id": definition.invariant_id},
            )
        seen_ids.add(definition.invariant_id)

        if definition.verification_logic not in SUPPORTED_VERIFICATION_LOGIC:
            raise PolicyConfigurationError(
                f"Invariant '{definition.invariant_id}' uses unsupported verification_logic "
                f"'{definition.verification_logic}'.",
                details={"invariant_id": definition.invariant_id},
            )

        _validate_transition_definitions(definition)

        if definition.enabled:
            active_definitions.append(definition)

    return active_definitions
