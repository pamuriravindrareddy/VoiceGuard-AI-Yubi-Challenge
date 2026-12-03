"""Configurable YAML rule loader and compiler for the Privacy Analyzer."""

from pathlib import Path
import re
from typing import Any

from pydantic import ValidationError
import yaml

from src.analyzers.privacy.models import CompiledPrivacyRule, PrivacyRuleDefinition
from src.core.exceptions import PolicyConfigurationError

DEFAULT_PRIVACY_RULES_PATH = Path(__file__).resolve().parent / "rules" / "default_privacy_rules.yaml"


def load_and_compile_privacy_rules(
    rules_path: str | Path | None = None,
    raw_rules: list[dict[str, Any]] | None = None,
) -> list[CompiledPrivacyRule]:
    """Load, validate, and compile privacy detection rules."""
    if raw_rules is None:
        target = Path(rules_path) if rules_path is not None else DEFAULT_PRIVACY_RULES_PATH
        if not target.exists():
            raise PolicyConfigurationError(
                f"Privacy configuration file does not exist: '{target}'.",
                details={"path": str(target)},
            )
        try:
            parsed = yaml.safe_load(target.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise PolicyConfigurationError(
                f"Unable to parse privacy rules from '{target}': {exc}",
                details={"path": str(target)},
            ) from exc
        if not isinstance(parsed, dict) or not isinstance(parsed.get("rules"), list) or not parsed["rules"]:
            raise PolicyConfigurationError(
                f"Privacy rules file '{target}' must define a non-empty 'rules' list.",
                details={"path": str(target)},
            )
        raw_rules = parsed["rules"]

    seen_ids: set[str] = set()
    compiled: list[CompiledPrivacyRule] = []
    for idx, raw in enumerate(raw_rules):
        try:
            defn = PrivacyRuleDefinition.model_validate(raw)
        except ValidationError as exc:
            raise PolicyConfigurationError(
                f"Invalid privacy rule at index {idx}: {exc.errors()[0]['msg']}",
                details={"index": idx, "errors": exc.errors()},
            ) from exc

        if defn.rule_id in seen_ids:
            raise PolicyConfigurationError(
                f"Duplicate privacy rule_id '{defn.rule_id}'.",
                details={"rule_id": defn.rule_id},
            )
        seen_ids.add(defn.rule_id)

        flags = 0 if defn.case_sensitive else re.IGNORECASE
        try:
            patterns = tuple(re.compile(p, flags) for p in defn.patterns)
            req_ctx = tuple(re.compile(p, flags) for p in defn.required_context_patterns)
            exc_ctx = tuple(re.compile(p, flags) for p in defn.exclude_context_patterns)
        except re.error as exc:
            raise PolicyConfigurationError(
                f"Invalid regex in privacy rule '{defn.rule_id}': {exc}",
                details={"rule_id": defn.rule_id},
            ) from exc

        if defn.enabled:
            compiled.append(
                CompiledPrivacyRule(
                    definition=defn,
                    compiled_patterns=patterns,
                    compiled_required_context=req_ctx,
                    compiled_exclude_context=exc_ctx,
                )
            )

    return compiled
