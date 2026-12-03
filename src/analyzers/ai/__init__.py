"""Optional, strictly advisory AI semantic analysis package."""

from src.analyzers.ai.analyzer import AIAnalyzer
from src.analyzers.ai.models import (
    AIAdvisoryItem,
    AIAnalysisResult,
    AIProviderConfig,
    PromptPayload,
    RawProviderResponse,
    RedactedTranscript,
    RedactedTurn,
)
from src.analyzers.ai.prompt_builder import AIPromptBuilder
from src.analyzers.ai.provider import (
    AIProvider,
    AIProviderConfigurationError,
    AIProviderConnectionError,
    AIProviderError,
    AIProviderRateLimitError,
    AIProviderResponseError,
    AIProviderTimeoutError,
    DisabledAIProvider,
    LocalSemanticAIProvider,
    OpenAICompatibleAIProvider,
)
from src.analyzers.ai.redaction import redact_text_for_ai, sanitize_transcript_for_ai
from src.analyzers.ai.response_parser import AIResponseParseError, AIResponseParser
from src.analyzers.ai.validators import AIOutputValidator

__all__ = [
    "AIAdvisoryItem",
    "AIAnalysisResult",
    "AIAnalyzer",
    "AIOutputValidator",
    "AIPromptBuilder",
    "AIProvider",
    "AIProviderConfig",
    "AIProviderConfigurationError",
    "AIProviderConnectionError",
    "AIProviderError",
    "AIProviderRateLimitError",
    "AIProviderResponseError",
    "AIProviderTimeoutError",
    "AIResponseParseError",
    "AIResponseParser",
    "DisabledAIProvider",
    "LocalSemanticAIProvider",
    "OpenAICompatibleAIProvider",
    "PromptPayload",
    "RawProviderResponse",
    "RedactedTranscript",
    "RedactedTurn",
    "redact_text_for_ai",
    "sanitize_transcript_for_ai",
]
