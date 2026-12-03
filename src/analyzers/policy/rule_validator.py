"""Validation and regex compilation for configurable policy rules."""

import re
from typing import Any

from pydantic import ValidationError

from src.analyzers.policy.models import CompiledPolicyRule, PolicyRuleDefinition
from src.core.exceptions import PolicyConfigurationError

_RULE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")


def _compile_patterns(
    patterns: list[str],
    *,
    flags: int,
    rule_id: str,
    field_name: str,
) -> tuple[re.Pattern[str], ...]:
    """Compile regex strings and raise PolicyConfigurationError on invalid patterns."""
    compiled: list[re.Pattern[str]] = []
    for idx, pattern in enumerate(patterns):
        if not isinstance(pattern, str) or not pattern.strip():
            raise PolicyConfigurationError(
                f"Rule '{rule_id}' has an empty pattern in '{field_name}' at index {idx}.",
                details={"rule_id": rule_id, "field": field_name, "index": idx},
            )
        try:
            compiled.append(re.compile(pattern, flags))
        except re.error as exc:
            raise PolicyConfigurationError(
                f"Rule '{rule_id}' has invalid regex in '{field_name}' at index {idx}: {exc}",
                details={"rule_id": rule_id, "field": field_name, "index": idx},
            ) from exc
    return tuple(compiled)


def validate_and_compile_rules(
    raw_rules: list[dict[str, Any]],
) -> list[CompiledPolicyRule]:
    """Validate raw rule configs, enforce unique rule IDs, and compile regexes."""
    if not raw_rules:
        raise PolicyConfigurationError("At least one policy rule must be configured.")

    seen_ids: set[str] = set()
    compiled_rules: list[CompiledPolicyRule] = []

    for idx, raw in enumerate(raw_rules):
        try:
            definition = PolicyRuleDefinition.model_validate(raw)
        except ValidationError as exc:
            rule_ref = raw.get("rule_id", f"index:{idx}") if isinstance(raw, dict) else f"index:{idx}"
            raise PolicyConfigurationError(
                f"Invalid policy rule '{rule_ref}': {exc.errors()[0]['msg']}",
                details={"rule_id": rule_ref, "errors": exc.errors()},
            ) from exc

        if not _RULE_ID_PATTERN.match(definition.rule_id):
            raise PolicyConfigurationError(
                f"Rule ID '{definition.rule_id}' contains unsupported characters.",
                details={"rule_id": definition.rule_id},
            )

        if definition.rule_id in seen_ids:
            raise PolicyConfigurationError(
                f"Duplicate policy rule_id detected: '{definition.rule_id}'.",
                details={"rule_id": definition.rule_id},
            )
        seen_ids.add(definition.rule_id)

        if definition.match_type == "phrase_with_context" and not definition.required_context_patterns:
            raise PolicyConfigurationError(
                f"Rule '{definition.rule_id}' with match_type='phrase_with_context' "
                "must define 'required_context_patterns'.",
                details={"rule_id": definition.rule_id},
            )

        flags = 0 if definition.case_sensitive else re.IGNORECASE
        compiled_patterns = _compile_patterns(
            definition.patterns,
            flags=flags,
            rule_id=definition.rule_id,
            field_name="patterns",
        )
        compiled_context = _compile_patterns(
            definition.required_context_patterns,
            flags=flags,
            rule_id=definition.rule_id,
            field_name="required_context_patterns",
        )
        compiled_excludes = _compile_patterns(
            definition.exclude_patterns,
            flags=flags,
            rule_id=definition.rule_id,
            field_name="exclude_patterns",
        )

        if definition.enabled:
            compiled_rules.append(
                CompiledPolicyRule(
                    definition=definition,
                    compiled_patterns=compiled_patterns,
                    compiled_context_patterns=compiled_context,
                    compiled_exclude_patterns=compiled_excludes,
                )
            )

    return compiled_rules
