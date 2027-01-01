"""Building a model adapter for a choice. Keys come only from the environment."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .models import AnthropicModel, Model, OpenAICompatibleModel, OpenAIResponsesModel, ScriptModel
from .picker import Choice
from .providers import make_client


def make_model(choice: Choice, *, script: Sequence[tuple[str, dict[str, Any]]] | None = None) -> Model:
    """A fresh model for one run. script is the call list for the script adapter."""
    if choice.provider is None:
        if script is None:
            raise ValueError("the script adapter needs a scenario's calls")
        return ScriptModel(list(script))
    client = make_client(choice.provider)
    if choice.provider.adapter == "anthropic":
        return AnthropicModel(choice.model, client=client)
    if choice.provider.adapter == "openai":
        return OpenAIResponsesModel(choice.model, client=client)
    return OpenAICompatibleModel(choice.model, client=client, adapter=choice.name)
