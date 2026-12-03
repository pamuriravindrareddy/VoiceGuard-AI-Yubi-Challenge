"""YAML loader for configurable invariant definitions."""

from pathlib import Path
from typing import Any

import yaml

from src.core.exceptions import PolicyConfigurationError


def _resolve_invariant_files(source: Path) -> list[Path]:
    if not source.exists():
        raise PolicyConfigurationError(
            f"Invariant configuration path does not exist: '{source}'.",
            details={"path": str(source)},
        )
    if source.is_file():
        if source.suffix.lower() not in {".yaml", ".yml"}:
            raise PolicyConfigurationError(
                f"Invariant configuration file must be YAML (.yaml/.yml): '{source}'.",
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
                f"No YAML invariant files found in directory: '{source}'.",
                details={"path": str(source)},
            )
        return files
    raise PolicyConfigurationError(
        f"Unsupported invariant configuration path: '{source}'.",
        details={"path": str(source)},
    )


def load_raw_invariants(invariants_path: str | Path) -> list[dict[str, Any]]:
    """Load raw invariant dictionaries from a YAML file or directory."""
    source = Path(invariants_path)
    files = _resolve_invariant_files(source)
    all_invariants: list[dict[str, Any]] = []

    for file_path in files:
        try:
            raw_text = file_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise PolicyConfigurationError(
                f"Unable to read invariant file '{file_path}': {exc}",
                details={"path": str(file_path)},
            ) from exc

        try:
            parsed = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise PolicyConfigurationError(
                f"Malformed YAML in invariant file '{file_path}': {exc}",
                details={"path": str(file_path)},
            ) from exc

        if not isinstance(parsed, dict) or "invariants" not in parsed:
            raise PolicyConfigurationError(
                f"Invariant file '{file_path}' must contain a top-level 'invariants' list.",
                details={"path": str(file_path)},
            )

        items = parsed["invariants"]
        if not isinstance(items, list) or len(items) == 0:
            raise PolicyConfigurationError(
                f"Invariant file '{file_path}' must define a non-empty 'invariants' list.",
                details={"path": str(file_path)},
            )

        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                raise PolicyConfigurationError(
                    f"Invariant entry at index {idx} in '{file_path}' must be a mapping.",
                    details={"path": str(file_path), "index": idx},
                )
            all_invariants.append(item)

    return all_invariants
