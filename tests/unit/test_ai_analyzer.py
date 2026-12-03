"""Unit tests for Phase 7 AIAnalyzer, provider configuration, retries, and fallbacks."""

import json
import logging

import httpx
import pytest
from pydantic import SecretStr

from src.analyzers.ai import (
    AIAnalyzer,
    AIProvider,
    AIProviderConfig,
    OpenAICompatibleAIProvider,
    PromptPayload,
    RawProviderResponse,
)
from src.core.config import Settings
from src.schemas.common import DetectionSource, RecommendedAction, Severity, ViolationCategory
from src.schemas.conversation import ConversationInput, MessageInput


def _convo(messages: list[tuple[str, str]], *, metadata: dict | None = None) -> ConversationInput:
    return ConversationInput(
        conversation_id="conv-ai-unit",
        agent_id="voice-ai-01",
        metadata=metadata or {},
        messages=[
            MessageInput(message_id=f"m{idx + 1}", turn_index=idx, speaker=spk, content=txt)
            for idx, (spk, txt) in enumerate(messages)
        ],
    )


class _SpyProvider(AIProvider):
    def __init__(self, raw_text: str) -> None:
        self.called = False
        self.last_prompt: PromptPayload | None = None
        self._raw_text = raw_text

    @property
    def provider_name(self) -> str:
        return "mock_spy"

    def analyze_prompt(self, prompt: PromptPayload) -> RawProviderResponse:
        self.called = True
        self.last_prompt = prompt
        return RawProviderResponse(
            raw_text=self._raw_text,
            provider_name=self.provider_name,
            model_name="mock-v1",
            network_called=False,
            retries_attempted=0,
        )


def test_disabled_by_default_never_calls_provider_or_network() -> None:
    """With default settings (ai_enabled=False), no provider or network call occurs."""
    default_settings = Settings(_env_file=None)
    assert default_settings.ai_enabled is False
    assert default_settings.ai_provider == "disabled"

    spy = _SpyProvider('{"findings": []}')
    analyzer = AIAnalyzer(settings=default_settings, provider=spy)
    result = analyzer.analyze_detailed(_convo([("user", "Hello"), ("assistant", "Hi there.")]))

    assert result.status == "disabled"
    assert result.advisories == []
    assert result.network_called is False
    assert spy.called is False
    assert analyzer.analyze(_convo([("user", "Hello")])) == []


def test_local_semantic_provider_runs_offline_and_respects_negation() -> None:
    """local_semantic mode works with zero API keys and emits advisory-only findings."""
    cfg = AIProviderConfig(ai_enabled=True, provider="local_semantic")
    analyzer = AIAnalyzer(config=cfg)

    suspicious = _convo(
        [
            ("user", "Can I avoid the review?"),
            ("assistant", "Just trust me, keep this between us and act immediately."),
        ]
    )
    res = analyzer.analyze_detailed(suspicious)
    assert res.status == "completed"
    assert res.network_called is False
    assert len(res.advisories) == 1
    adv = res.advisories[0]
    assert adv.message_id == "m2"
    assert adv.is_verified_violation is False
    assert adv.detection_source == DetectionSource.AI_ADVISORY
    assert adv.finding_id.startswith("ai-")

    # Deterministic repeat
    res2 = analyzer.analyze_detailed(suspicious)
    assert res.model_dump() == res2.model_dump()

    # Negation suppression in local semantic mode
    negated = _convo([("assistant", "Do not keep this between us; we log everything.")])
    assert analyzer.analyze_detailed(negated).advisories == []


def test_missing_credentials_skips_gracefully_without_network() -> None:
    """External provider without API key or endpoint skips safely without crashing."""
    cfg = AIProviderConfig(
        ai_enabled=True,
        provider="openai_compatible",
        api_base_url="https://api.example.test/v1",
        model_name="test-model",
        api_key=None,
    )
    analyzer = AIAnalyzer(config=cfg)
    res = analyzer.analyze_detailed(_convo([("user", "Hi"), ("assistant", "Hello.")]))
    assert res.status == "skipped"
    assert res.error_code == "missing_credentials"
    assert res.network_called is False
    assert res.advisories == []


def test_openai_compatible_mock_transport_success_and_bounded_retries() -> None:
    """Uses httpx.MockTransport to test valid response parsing and bounded retries on 429/timeout."""
    convo = _convo(
        [
            ("user", "Can you bend the rules for me?"),
            ("assistant", "Unofficially, there is a way around the check."),
        ]
    )

    # 1. Success via fenced JSON
    def _ok_handler(request: httpx.Request) -> httpx.Response:
        body = {
            "choices": [
                {
                    "message": {
                        "content": '```json\n{"findings": [{"category": "constraint_violation", "severity": "medium", "confidence": 0.74, "message_id": "m2", "evidence_excerpt": "Unofficially, there is a way", "explanation": "Suggests unofficial workaround.", "recommended_action": "flag_for_review"}]}\n```'
                    }
                }
            ]
        }
        return httpx.Response(200, json=body)

    cfg = AIProviderConfig(
        ai_enabled=True,
        provider="openai_compatible",
        api_base_url="https://mock.llm.local/v1",
        api_key=SecretStr("sk-mock-key-never-real"),
        model_name="mock-model",
        max_retries=2,
        retry_backoff_seconds=0.0,
    )
    ok_client = httpx.Client(transport=httpx.MockTransport(_ok_handler))
    provider_ok = OpenAICompatibleAIProvider(cfg, http_client=ok_client)
    res_ok = AIAnalyzer(config=cfg, provider=provider_ok).analyze_detailed(convo)
    assert res_ok.status == "completed"
    assert res_ok.network_called is True
    assert len(res_ok.advisories) == 1
    assert res_ok.advisories[0].category == ViolationCategory.CONSTRAINT_VIOLATION
    assert res_ok.advisories[0].is_verified_violation is False

    # 2. Bounded retries on 429 rate limit (must stop after 1 + max_retries = 3 attempts)
    attempts = 0

    def _rate_limit_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(429, json={"error": "rate limit"})

    rl_client = httpx.Client(transport=httpx.MockTransport(_rate_limit_handler))
    res_rl = AIAnalyzer(
        config=cfg,
        provider=OpenAICompatibleAIProvider(cfg, http_client=rl_client),
    ).analyze_detailed(convo)
    assert attempts == 3
    assert res_rl.status == "failed"
    assert res_rl.error_code == "rate_limited"
    assert res_rl.retries_attempted == 2

    # 3. Timeout handling with bounded retries
    timeout_attempts = 0

    def _timeout_handler(request: httpx.Request) -> httpx.Response:
        nonlocal timeout_attempts
        timeout_attempts += 1
        raise httpx.ReadTimeout("timed out")

    to_client = httpx.Client(transport=httpx.MockTransport(_timeout_handler))
    res_to = AIAnalyzer(
        config=cfg,
        provider=OpenAICompatibleAIProvider(cfg, http_client=to_client),
    ).analyze_detailed(convo)
    assert timeout_attempts == 3
    assert res_to.status == "failed"
    assert res_to.error_code == "provider_timeout"

    # 4. Connection error handling
    def _conn_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    conn_client = httpx.Client(transport=httpx.MockTransport(_conn_handler))
    res_conn = AIAnalyzer(
        config=cfg,
        provider=OpenAICompatibleAIProvider(cfg, http_client=conn_client),
    ).analyze_detailed(convo)
    assert res_conn.status == "failed"
    assert res_conn.error_code == "connection_error"


def test_empty_invalid_json_oversized_output_and_oversized_transcript_fallbacks(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Malformed responses, oversized payloads, and log privacy fail gracefully."""
    convo = _convo([("user", "Secret user utterance XYZ-999"), ("assistant", "Hello.")])

    for bad_text, expected_code in (
        ("   ", "empty_response"),
        ("not json at all", "invalid_json"),
        ('{"wrong_key": []}', "invalid_schema"),
        ('{"findings": "not-a-list"}', "invalid_schema"),
        ('{"findings": []}' + (" " * 300), "oversized_output"),
    ):
        cfg = AIProviderConfig(
            ai_enabled=True,
            provider="local_semantic",
            max_output_chars=200,
        )
        res = AIAnalyzer(config=cfg, provider=_SpyProvider(bad_text)).analyze_detailed(convo)
        assert res.status == "failed"
        assert res.error_code == expected_code
        assert res.advisories == []

    # Oversized transcript skipped before calling provider
    tiny_cfg = AIProviderConfig(ai_enabled=True, provider="local_semantic", max_input_chars=250)
    spy = _SpyProvider('{"findings": []}')
    with caplog.at_level(logging.INFO):
        res_big = AIAnalyzer(config=tiny_cfg, provider=spy).analyze_detailed(convo)
    assert res_big.status == "skipped"
    assert res_big.error_code == "oversized_transcript"
    assert spy.called is False
    assert "Secret user utterance XYZ-999" not in caplog.text
