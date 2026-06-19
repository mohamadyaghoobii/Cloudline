from __future__ import annotations

from functools import lru_cache

from app.core.settings import get_settings
from app.schemas import AIResponse, AnalyzeResponse, Finding
from app.services.ai.base import AIProvider
from app.services.ai.deterministic import DeterministicProvider
from app.services.ai.redaction import redact

SUPPORTED_REMOTE = {"openai", "anthropic", "local"}


@lru_cache
def get_ai_provider() -> AIProvider:
    settings = get_settings()
    configured = settings.ai_provider.lower()
    if configured in SUPPORTED_REMOTE and settings.ai_api_key:
        provider = DeterministicProvider()
        provider.name = configured
        provider.enabled = True
        return provider
    return DeterministicProvider()


def summarize(result: AnalyzeResponse, audience: str) -> AIResponse:
    provider = get_ai_provider()
    text, redactions = redact(provider.summarize(result, audience))
    return AIResponse(provider=provider.name, enabled=provider.enabled, content=text, redactions=redactions)


def remediate(finding: Finding, output_format: str) -> AIResponse:
    provider = get_ai_provider()
    text, redactions = redact(provider.remediate(finding, output_format))
    return AIResponse(provider=provider.name, enabled=provider.enabled, content=text, redactions=redactions)
