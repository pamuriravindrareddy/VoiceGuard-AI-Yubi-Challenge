"""YAML policy rule loader supporting single files and rule directories."""

from pathlib import Path
from typing import Any

import yaml

from src.core.exceptions import PolicyConfigurationError


def _resolve_rule_files(source: Path) -> list[Path]:
    """Return sorted YAML rule file paths from a file or directory."""
    if not source.exists():
        raise PolicyConfigurationError(
            f"Policy configuration path does not exist: '{source}'.",
            details={"path": str(source)},
        )

    if source.is_file():
        if source.suffix.lower() not in {".yaml", ".yml"}:
            raise PolicyConfigurationError(
                f"Policy configuration file must be YAML (.yaml/.yml): '{source}'.",
                details={"path": str(source)},
            )
        return [source]

    if source.is_dir():
        files = sorted(
            p
            for p in source.iterdir()
            if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
        )
        if not files:
            raise PolicyConfigurationError(
                f"No YAML policy files found in directory: '{source}'.",
                details={"path": str(source)},
            )
        return files

    raise PolicyConfigurationError(
        f"Unsupported policy configuration path type: '{source}'.",
        details={"path": str(source)},
    )


def load_raw_rules_from_file(file_path: Path) -> list[dict[str, Any]]:
    """Parse a single YAML rule file into raw rule dictionaries."""
    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyConfigurationError(
            f"Unable to read policy file '{file_path}': {exc}",
            details={"path": str(file_path)},
        ) from exc

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise PolicyConfigurationError(
            f"Malformed YAML in policy file '{file_path}': {exc}",
            details={"path": str(file_path)},
        ) from exc

    if not isinstance(parsed, dict) or "rules" not in parsed:
        raise PolicyConfigurationError(
            f"Policy file '{file_path}' must contain a top-level 'rules' list.",
            details={"path": str(file_path)},
        )

    rules = parsed["rules"]
    if not isinstance(rules, list) or len(rules) == 0:
        raise PolicyConfigurationError(
            f"Policy file '{file_path}' must define a non-empty 'rules' list.",
            details={"path": str(file_path)},
        )

    validated_dicts: list[dict[str, Any]] = []
    for idx, item in enumerate(rules):
        if not isinstance(item, dict):
            raise PolicyConfigurationError(
                f"Rule entry at index {idx} in '{file_path}' must be a mapping.",
                details={"path": str(file_path), "index": idx},
            )
        validated_dicts.append(item)

    return validated_dicts


def load_raw_rules(rules_path: str | Path) -> list[dict[str, Any]]:
    """Load raw rule dictionaries from a YAML file or directory of YAML files."""
    source = Path(rules_path)
    files = _resolve_rule_files(source)
    all_rules: list[dict[str, Any]] = []
    for file_path in files:
        all_rules.extend(load_raw_rules_from_file(file_path))
    return all_rules
