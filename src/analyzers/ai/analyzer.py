"""Optional, strictly advisory AI semantic analyzer with safe redaction and fallbacks."""

from src.analyzers.ai.models import AIAnalysisResult, AIProviderConfig
from src.analyzers.ai.prompt_builder import AIPromptBuilder
from src.analyzers.ai.provider import (
    AIProvider,
    AIProviderConfigurationError,
    AIProviderError,
    DisabledAIProvider,
    LocalSemanticAIProvider,
    OpenAICompatibleAIProvider,
)
from src.analyzers.ai.redaction import sanitize_transcript_for_ai
from src.analyzers.ai.response_parser import AIResponseParseError, AIResponseParser
from src.analyzers.ai.validators import AIOutputValidator
from src.analyzers.base import BaseAIAnalyzer
from src.core.config import Settings
from src.core.logging import get_logger
from src.schemas.conversation import ConversationInput
from src.schemas.violation import AIAdvisoryFinding

logger = get_logger(__name__)


class AIAnalyzer(BaseAIAnalyzer):
    """Advisory-only AI semantic analyzer that never modifies deterministic results."""

    def __init__(
        self,
        *,
        config: AIProviderConfig | None = None,
        settings: Settings | None = None,
        provider: AIProvider | None = None,
    ) -> None:
        if config is not None:
            self._config = config
        elif settings is not None:
            self._config = AIProviderConfig(
                ai_enabled=settings.ai_enabled,
                provider=settings.ai_provider,
                model_name=settings.ai_model_name,
                api_base_url=settings.ai_api_base_url,
                api_key=settings.ai_api_key,
                timeout_seconds=settings.ai_timeout_seconds,
                max_input_chars=settings.ai_max_input_chars,
                max_output_chars=settings.ai_max_output_chars,
                max_retries=settings.ai_max_retries,
            )
        else:
            self._config = AIProviderConfig()

        if provider is not None:
            self._provider = provider
        else:
            self._provider = self._build_default_provider(self._config)

        self._prompt_builder = AIPromptBuilder()
        self._parser = AIResponseParser()
        self._validator = AIOutputValidator()

    @staticmethod
    def _build_default_provider(cfg: AIProviderConfig) -> AIProvider:
        if not cfg.ai_enabled or cfg.provider == "disabled":
            return DisabledAIProvider()
        if cfg.provider == "local_semantic":
            return LocalSemanticAIProvider(model_name=cfg.model_name)
        return OpenAICompatibleAIProvider(cfg)

    @property
    def config(self) -> AIProviderConfig:
        return self._config

    def analyze_detailed(self, conversation: ConversationInput) -> AIAnalysisResult:
        """Run optional AI advisory analysis with redaction, validation, and graceful fallback."""
        if not self._config.ai_enabled or self._config.provider == "disabled":
            return AIAnalysisResult(
                status="disabled",
                provider="disabled",
                model_name=None,
                advisories=[],
                redaction_applied=False,
                network_called=False,
            )

        redacted = sanitize_transcript_for_ai(
            conversation,
            apply_redaction=self._config.redact_before_transmit,
        )

        # Map message_id -> (original_content, redacted_content) for excerpt verification
        message_contents: dict[str, tuple[str, str]] = {}
        orig_by_id: dict[str, str] = {}
        for idx, msg in enumerate(conversation.messages):
            turn_index = msg.turn_index if msg.turn_index is not None else idx
            msg_id = msg.message_id or f"msg-{turn_index + 1}"
            orig_by_id[msg_id] = msg.content
        for turn in redacted.turns:
            message_contents[turn.message_id] = (
                orig_by_id.get(turn.message_id, turn.redacted_content),
                turn.redacted_content,
            )

        try:
            prompt = self._prompt_builder.build(
                redacted,
                max_input_chars=self._config.max_input_chars,
            )
        except ValueError as exc:
            logger.warning(
                "AI analysis skipped due to oversized transcript",
                extra={
                    "conversation_id": redacted.conversation_id,
                    "provider": self._provider.provider_name,
                    "error_code": "oversized_transcript",
                },
            )
            return AIAnalysisResult(
                status="skipped",
                provider=self._provider.provider_name,
                model_name=self._config.model_name,
                redaction_applied=self._config.redact_before_transmit,
                network_called=False,
                error_code="oversized_transcript",
                error_message=str(exc),
            )

        try:
            raw_resp = self._provider.analyze_prompt(prompt)
        except AIProviderConfigurationError as exc:
            logger.warning(
                "AI analysis skipped due to incomplete provider configuration",
                extra={
                    "conversation_id": redacted.conversation_id,
                    "provider": self._provider.provider_name,
                    "error_code": exc.error_code,
                },
            )
            return AIAnalysisResult(
                status="skipped",
                provider=self._provider.provider_name,
                model_name=self._config.model_name,
                redaction_applied=self._config.redact_before_transmit,
                network_called=False,
                retries_attempted=exc.retries_attempted,
                error_code=exc.error_code,
                error_message=exc.message,
            )
        except AIProviderError as exc:
            logger.warning(
                "AI provider execution failed; falling back gracefully",
                extra={
                    "conversation_id": redacted.conversation_id,
                    "provider": self._provider.provider_name,
                    "error_code": exc.error_code,
                    "retries_attempted": exc.retries_attempted,
                },
            )
            return AIAnalysisResult(
                status="failed",
                provider=self._provider.provider_name,
                model_name=self._config.model_name,
                redaction_applied=self._config.redact_before_transmit,
                network_called=self._provider.provider_name == "openai_compatible",
                retries_attempted=exc.retries_attempted,
                error_code=exc.error_code,
                error_message=exc.message,
            )

        try:
            raw_findings = self._parser.parse(
                raw_resp.raw_text,
                max_output_chars=self._config.max_output_chars,
            )
        except AIResponseParseError as exc:
            logger.warning(
                "AI response parsing failed; falling back gracefully",
                extra={
                    "conversation_id": redacted.conversation_id,
                    "provider": raw_resp.provider_name,
                    "error_code": exc.error_code,
                },
            )
            return AIAnalysisResult(
                status="failed",
                provider=raw_resp.provider_name,
                model_name=raw_resp.model_name,
                redaction_applied=self._config.redact_before_transmit,
                network_called=raw_resp.network_called,
                retries_attempted=raw_resp.retries_attempted,
                error_code=exc.error_code,
                error_message=exc.message,
            )

        advisories, rejected_count = self._validator.validate_findings(
            raw_findings,
            provider_name=raw_resp.provider_name,
            message_contents=message_contents,
        )

        logger.info(
            "AI advisory analysis completed",
            extra={
                "conversation_id": redacted.conversation_id,
                "provider": raw_resp.provider_name,
                "advisory_count": len(advisories),
                "rejected_findings_count": rejected_count,
                "redaction_count": redacted.redaction_count,
            },
        )
        return AIAnalysisResult(
            status="completed",
            provider=raw_resp.provider_name,
            model_name=raw_resp.model_name,
            advisories=advisories,
            rejected_findings_count=rejected_count,
            redaction_applied=self._config.redact_before_transmit,
            network_called=raw_resp.network_called,
            retries_attempted=raw_resp.retries_attempted,
        )

    def analyze(self, conversation: ConversationInput) -> list[AIAdvisoryFinding]:
        """Implement BaseAIAnalyzer interface returning strictly advisory findings."""
        result = self.analyze_detailed(conversation)
        return [item.to_schema_advisory() for item in result.advisories]
