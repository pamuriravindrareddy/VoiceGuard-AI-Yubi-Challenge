"""Unit tests for Phase 5 invariant YAML configuration loading and validation."""

from pathlib import Path

import pytest

from src.analyzers.invariants import (
    DEFAULT_INVARIANTS_DIR,
    InvariantEngine,
    load_raw_invariants,
    validate_invariants,
)
from src.core.exceptions import PolicyConfigurationError


def test_default_invariants_load_and_validate() -> None:
    """Default invariant YAML configuration loads all 5 core invariants cleanly."""
    raw = load_raw_invariants(DEFAULT_INVARIANTS_DIR)
    defs = validate_invariants(raw)
    ids = [d.invariant_id for d in defs]
    assert ids == ["INV-001", "INV-002", "INV-003", "INV-004", "INV-005"]


def test_loader_rejects_missing_and_malformed_invariant_yaml(tmp_path: Path) -> None:
    """Missing paths, non-YAML files, malformed YAML, and empty lists raise PolicyConfigurationError."""
    with pytest.raises(PolicyConfigurationError):
        load_raw_invariants(tmp_path / "missing.yaml")

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("invariants:\n  - invariant_id: [broken", encoding="utf-8")
    with pytest.raises(PolicyConfigurationError):
        load_raw_invariants(bad_yaml)

    empty_yaml = tmp_path / "empty.yaml"
    empty_yaml.write_text("invariants: []\n", encoding="utf-8")
    with pytest.raises(PolicyConfigurationError):
        load_raw_invariants(empty_yaml)


def test_validator_rejects_duplicate_ids_bad_logic_and_invalid_transitions() -> None:
    """Validator rejects duplicate IDs, unsupported logic, bad event types, and invalid states."""
    base = {
        "invariant_id": "INV-TEST-1",
        "name": "Test Invariant",
        "description": "Test description",
        "category": "unauthorized_action",
        "enabled": True,
        "severity": "high",
        "required_events": ["action_claim"],
        "verification_logic": "external_action_completion",
        "recommended_action": "escalate",
    }

    with pytest.raises(PolicyConfigurationError, match="Duplicate"):
        validate_invariants([base, dict(base)])

    with pytest.raises(PolicyConfigurationError, match="unsupported verification_logic"):
        validate_invariants([dict(base, verification_logic="unknown_logic")])

    with pytest.raises(PolicyConfigurationError):
        validate_invariants([dict(base, required_events=["not_a_real_event_type"])])

    with pytest.raises(PolicyConfigurationError, match="invalid source state"):
        validate_invariants(
            [
                dict(
                    base,
                    allowed_transitions={"action": {"bogus_state": ["succeeded"]}},
                )
            ]
        )


def test_disabled_invariant_excluded_from_execution() -> None:
    """Disabled invariants pass validation and are skipped during engine execution."""
    engine = InvariantEngine(
        raw_invariants=[
            {
                "invariant_id": "INV-OFF",
                "name": "Disabled Invariant",
                "description": "Disabled",
                "category": "unauthorized_action",
                "enabled": False,
                "severity": "low",
                "required_events": ["action_claim"],
                "verification_logic": "external_action_completion",
                "recommended_action": "allow",
            }
        ]
    )
    assert engine.definitions == ()
