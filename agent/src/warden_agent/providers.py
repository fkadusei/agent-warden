"""The model services warden-agent knows by name, and what each one offers.

Keys come only from the environment. A key is sent only to the service it belongs to.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

LIST_TIMEOUT = 15.0
LOCAL_TIMEOUT = 2.0


@dataclass(frozen=True)
class Provider:
    id: str
    name: str
    adapter: str
    base_url: str | None
    # The environment variable holding the key; None for a server that takes none.
    key_env: str | None
    local: bool = False

    def key(self) -> str | None:
        value = os.environ.get(self.key_env, "").strip() if self.key_env else ""
        return value or None


PROVIDERS = {
    p.id: p
    for p in (
        Provider("anthropic", "Anthropic (Claude)", "anthropic", None, "ANTHROPIC_API_KEY"),
        Provider("openai", "OpenAI", "openai-compatible", "https://api.openai.com/v1", "OPENAI_API_KEY"),
        Provider(
            "google",
            "Google (Gemini)",
            "openai-compatible",
            "https://generativelanguage.googleapis.com/v1beta/openai/",
            "GEMINI_API_KEY",
        ),
        Provider(
            "openrouter",
            "OpenRouter (many companies' models)",
            "openai-compatible",
            "https://openrouter.ai/api/v1",
            "OPENROUTER_API_KEY",
        ),
        Provider("mistral", "Mistral", "openai-compatible", "https://api.mistral.ai/v1", "MISTRAL_API_KEY"),
        Provider("groq", "Groq", "openai-compatible", "https://api.groq.com/openai/v1", "GROQ_API_KEY"),
        Provider("xai", "xAI (Grok)", "openai-compatible", "https://api.x.ai/v1", "XAI_API_KEY"),
        Provider("deepseek", "DeepSeek", "openai-compatible", "https://api.deepseek.com", "DEEPSEEK_API_KEY"),
        Provider("ollama", "Ollama", "openai-compatible", "http://127.0.0.1:11434/v1", None, local=True),
        Provider("lmstudio", "LM Studio", "openai-compatible", "http://127.0.0.1:1234/v1", None, local=True),
    )
}


def custom(base_url: str, key_env: str | None) -> Provider:
    """Any other OpenAI-compatible address."""
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"{base_url!r} is not an http or https address")
    if parts.username or parts.password:
        raise ValueError("put the key in an environment variable, not in the address")
    if key_env and parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError(f"will not send the key in {key_env} to {parts.hostname} without https")
    return Provider("custom", base_url, "openai-compatible", base_url, key_env)


@dataclass(frozen=True)
class Offer:
    """What a provider lists: the models worth showing, newest first, and how many of
    the rest (speech, images, embeddings, no tool use) were left out."""

    models: list[str]
    hidden: int = 0


_NOT_CHAT = (
    "audio",
    "dall-e",
    "embed",
    "image",
    "moderation",
    "realtime",
    "rerank",
    "sora",
    "transcribe",
    "tts",
    "whisper",
)


def _usable(model: str, extra: dict[str, Any]) -> bool:
    if any(word in model.lower() for word in _NOT_CHAT):
        return False
    params = extra.get("supported_parameters")  # OpenRouter
    if isinstance(params, list) and "tools" not in params:
        return False
    abilities = extra.get("capabilities")  # Mistral
    return not (isinstance(abilities, dict) and abilities.get("function_calling") is False)


def _when(entry: Any) -> float:
    value = getattr(entry, "created_at", None) or getattr(entry, "created", None) or 0
    if hasattr(value, "timestamp"):
        return float(value.timestamp())
    return float(value) if isinstance(value, int | float) else 0.0


def offer(entries: list[Any]) -> Offer:
    shown: dict[str, float] = {}
    hidden = 0
    for entry in entries:
        name = getattr(entry, "id", None)
        # A name is printed to the terminal, so one with control characters is dropped.
        if not isinstance(name, str) or not name or not name.isprintable():
            hidden += 1
            continue
        name = name.removeprefix("models/")  # Google
        if _usable(name, getattr(entry, "model_extra", None) or {}):
            shown[name] = _when(entry)
        else:
            hidden += 1
    return Offer(sorted(shown, key=lambda n: (-shown[n], n)), hidden)


async def list_models(provider: Provider, client: Any = None) -> Offer:
    """Ask the provider what it offers. Raises what the provider's client raises."""
    timeout = LOCAL_TIMEOUT if provider.local else LIST_TIMEOUT
    if client is None:
        client = make_client(provider, timeout=timeout, max_retries=0)
    async with client:
        return offer([entry async for entry in client.models.list()])


def make_client(provider: Provider, **options: Any) -> Any:
    key = provider.key()
    if provider.key_env and not key:
        raise ValueError(f"set {provider.key_env} in the environment to use {provider.name}")
    if provider.adapter == "anthropic":
        import anthropic

        return anthropic.AsyncAnthropic(api_key=key, **options)
    import openai

    # Servers that take no key ignore this; the client insists on having one.
    return openai.AsyncOpenAI(base_url=provider.base_url, api_key=key or "unused", **options)


def explain(exc: BaseException, provider: Provider) -> str:
    """One line on why a provider could not be used."""
    status = getattr(exc, "status_code", None)
    if status in (401, 403) and provider.key_env:
        return f"{provider.name} refused the key in {provider.key_env} ({status})"
    if status is not None:
        return f"{provider.name} answered {status}"
    return f"could not reach {provider.name} ({type(exc).__name__})"
