"""Choosing a model: from flags, from a saved choice, or by asking.

Only names are saved, never a key.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .providers import PROVIDERS, Offer, Provider, custom, explain, list_models

SHOW = 20


@dataclass(frozen=True)
class Choice:
    """A model to run. provider is None for the script adapter."""

    provider: Provider | None
    model: str

    @property
    def name(self) -> str:
        if self.provider is None:
            return "script"
        return "openai-compatible" if self.provider.id == "custom" else self.provider.id


def add_model_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--provider", choices=list(PROVIDERS), help="model service; with no --model, pick from its list"
    )
    p.add_argument("--model", help="model name; leave out to pick from a list")
    p.add_argument("--pick", action="store_true", help="ask which model to use, even if a choice is saved")
    p.add_argument(
        "--adapter",
        choices=["anthropic", "openai-compatible", "script"],
        help="script replays a scenario's calls without a model; the others name an API directly",
    )
    p.add_argument("--base-url", help="any other OpenAI-compatible endpoint")
    p.add_argument(
        "--api-key-env",
        help="environment variable holding the key for --base-url; without it no key is sent "
        "(keys are never taken as flags)",
    )


def saved_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME")
    return (Path(base) if base else Path.home() / ".config") / "warden-agent" / "model.json"


def save(choice: Choice, path: Path) -> None:
    if choice.provider is None:
        raise ValueError("the script adapter is not a model to save")
    data = {"provider": choice.provider.id, "model": choice.model}
    if choice.provider.id == "custom":
        data["base_url"] = choice.provider.base_url or ""
        if choice.provider.key_env:
            data["api_key_env"] = choice.provider.key_env
    path.parent.mkdir(parents=True, exist_ok=True)
    # mkstemp makes the file readable by its owner only.
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".model-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, indent=2) + "\n")
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def load(path: Path) -> Choice | None:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    try:
        data = json.loads(text)
        model = data["model"]
        if data["provider"] == "custom":
            provider = custom(data["base_url"], data.get("api_key_env"))
        else:
            provider = PROVIDERS[data["provider"]]
        if not isinstance(model, str) or not model:
            raise ValueError("no model name")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ValueError(
            f"the saved model choice in {path} cannot be read; use --pick to choose again"
        ) from exc
    return Choice(provider, model)


def resolve(args: argparse.Namespace, *, use_saved: bool = True) -> Choice:
    """The model the flags name; else the saved one; else ask. Raises ValueError."""
    if args.adapter == "script":
        return Choice(None, args.model or "scenario-script")
    if args.provider and (args.adapter or args.base_url or args.api_key_env):
        raise ValueError("--provider already decides the API, address and key; leave the other flags out")

    if args.adapter == "anthropic" and (args.base_url or args.api_key_env):
        raise ValueError("--base-url and --api-key-env are for OpenAI-compatible services")

    provider: Provider | None = None
    if args.provider:
        provider = PROVIDERS[args.provider]
    elif args.adapter == "anthropic":
        provider = PROVIDERS["anthropic"]
    elif args.base_url:
        provider = custom(args.base_url, args.api_key_env)
    elif args.adapter == "openai-compatible":
        provider = PROVIDERS["openai"]
        if args.api_key_env:
            provider = Provider("openai", "OpenAI", provider.adapter, provider.base_url, args.api_key_env)

    if args.model and not args.pick:
        if provider is None:
            raise ValueError("--model needs --provider, so that the right service is asked")
        return _ready(Choice(provider, args.model))

    path = saved_path()
    if provider is None and use_saved and not args.pick:
        saved = load(path)
        if saved is not None:
            print(f"Using your saved model (--pick to change it): {saved.name} / {saved.model}")
            return _ready(saved)

    if not sys.stdin.isatty():
        raise ValueError("no model chosen: give --provider and --model (see: warden-agent models)")
    try:
        choice = pick(provider)
        if input("Use this model from now on? [y/N] ").strip().lower() in ("y", "yes"):
            save(choice, path)
            print(f"Saved in {path} (names only, no key).")
    except EOFError as exc:
        raise ValueError("no model chosen") from exc
    return choice


def _ready(choice: Choice) -> Choice:
    p = choice.provider
    if p is not None and p.key_env and not p.key():
        raise ValueError(f"set {p.key_env} in the environment to use {p.name}")
    return choice


type Lister = Callable[[Provider], Offer]


def _list(provider: Provider) -> Offer:
    return asyncio.run(list_models(provider))


def running_locally(lister: Lister = _list) -> dict[str, Offer]:
    """Local model servers that answer now. Nothing is started or downloaded."""
    found = {}
    for p in PROVIDERS.values():
        if p.local:
            try:
                found[p.id] = lister(p)
            except Exception:  # noqa: S112 - not running, or something else has the port
                continue
    return found


def pick(provider: Provider | None = None, lister: Lister = _list) -> Choice:
    offers: dict[str, Offer] = {}
    if provider is None:
        offers = running_locally(lister)
        provider = _pick_provider(offers)
    _ready(Choice(provider, ""))
    found = offers.get(provider.id)
    if found is None:
        try:
            found = lister(provider)
        except Exception as exc:
            if getattr(exc, "status_code", None) in (401, 403):
                raise ValueError(explain(exc, provider)) from exc
            print(f"No list of models: {explain(exc, provider)}.")
            found = Offer([])
    return Choice(provider, _pick_model(provider, found))


def _pick_provider(local: dict[str, Offer]) -> Provider:
    ready = [p for p in PROVIDERS.values() if (p.id in local if p.local else p.key())]
    missing = [p for p in PROVIDERS.values() if not p.local and not p.key()]
    print("Which model service?")
    for i, p in enumerate(ready, 1):
        print(f"  {i}. {p.name}{' (on this computer)' if p.local else ''}")
    other = len(ready) + 1
    print(f"  {other}. Another OpenAI-compatible address")
    if missing:
        print("To use one of these, set its key in this terminal first:")
        for p in missing:
            print(f"     {p.name}: {p.key_env}")
    while True:
        answer = input(f"Number [1-{other}]: ").strip()
        if answer.isdecimal() and 1 <= int(answer) <= other:
            break
    if int(answer) <= len(ready):
        return ready[int(answer) - 1]
    url = input("Address (for example https://models.example.com/v1): ").strip()
    env = input("Environment variable holding its key (Enter for none): ").strip()
    return custom(url, env or None)


def _pick_model(provider: Provider, found: Offer) -> str:
    shown = found.models
    if shown:
        print(f"\n{provider.name} offers {len(shown)} models that may suit, newest first.")
        if found.hidden:
            print(f"({found.hidden} left out: made for speech, images or search, or unable to use tools.)")
    while True:
        for i, name in enumerate(shown[:SHOW], 1):
            print(f"  {i:2}. {name}")
        if len(shown) > SHOW:
            print(f"  ... and {len(shown) - SHOW} more; type part of a name to search")
        answer = input("Number, part of a name, or a full name: " if shown else "Model name: ").strip()
        if not answer:
            shown = found.models
            continue
        if answer.isdecimal() and 1 <= int(answer) <= min(len(shown), SHOW):
            return shown[int(answer) - 1]
        if answer in found.models or not found.models:
            return answer
        matches = [m for m in found.models if answer.lower() in m.lower()]
        if matches:
            shown = matches
            continue
        if input(f"{answer!r} is not in the list. Use it anyway? [y/N] ").strip().lower() in ("y", "yes"):
            return answer


def print_models(provider: Provider | None, lister: Lister = _list) -> int:
    """Print what the configured providers offer, for reading or for scripts."""
    listed = 0
    for p in [provider] if provider else list(PROVIDERS.values()):
        if p.key_env and not p.key():
            print(f"# {p.id}: set {p.key_env} to list its models")
            continue
        try:
            found = lister(p)
        except Exception as exc:
            print(f"# {p.id}: {'not running' if p.local else explain(exc, p)}")
            continue
        listed += 1
        print(f"# {p.id}: {len(found.models)} models, {found.hidden} left out")
        for name in found.models:
            print(f"{p.id} {name}")
    return 0 if listed else 1
