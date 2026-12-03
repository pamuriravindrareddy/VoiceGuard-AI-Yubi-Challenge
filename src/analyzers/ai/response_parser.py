"""Strict JSON extraction and envelope parsing for untrusted AI model responses."""

import json
import re
from typing import Any

_FENCED_JSON_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)


class AIResponseParseError(Exception):
    """Raised when raw model text is empty, oversized, non-JSON, or invalid schema."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class AIResponseParser:
    """Extracts structured finding dictionaries safely from raw LLM outputs."""

    def parse(self, raw_text: str, *, max_output_chars: int) -> list[Any]:
        """Parse raw model output into a list of candidate finding objects."""
        if not isinstance(raw_text, str) or not raw_text.strip():
            raise AIResponseParseError("empty_response", "AI provider returned an empty response.")

        if len(raw_text) > max_output_chars:
            raise AIResponseParseError(
                "oversized_output",
                f"AI provider output ({len(raw_text)} chars) exceeds max_output_chars ({max_output_chars}).",
            )

        cleaned = raw_text.strip()
        fenced_match = _FENCED_JSON_RE.search(cleaned)
        if fenced_match is not None:
            cleaned = fenced_match.group(1).strip()

        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise AIResponseParseError(
                "invalid_json",
                f"AI provider output is not valid JSON: {exc.msg}.",
            ) from exc

        if not isinstance(parsed, dict) or "findings" not in parsed:
            raise AIResponseParseError(
                "invalid_schema",
                "AI response JSON must be an object containing a 'findings' list.",
            )

        findings = parsed["findings"]
        if not isinstance(findings, list):
            raise AIResponseParseError(
                "invalid_schema",
                "AI response 'findings' field must be a JSON array.",
            )

        return findings
