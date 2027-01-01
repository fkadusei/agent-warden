import argparse
import json
import ssl
import stat
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx2
import pytest

from warden_agent import picker
from warden_agent.cli import _connection_error, main
from warden_agent.picker import Choice, add_model_arguments, load, pick, resolve, save
from warden_agent.providers import PROVIDERS, Offer, Provider, custom, make_client, offer


@pytest.fixture(autouse=True)
def clean(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for p in PROVIDERS.values():
        if p.key_env:
            monkeypatch.delenv(p.key_env, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))


def parse(*argv: str) -> argparse.Namespace:
    p = argparse.ArgumentParser()
    add_model_arguments(p)
    return p.parse_args(argv)


def answers(monkeypatch: pytest.MonkeyPatch, *lines: str) -> None:
    left = iter(lines)

    def reply(prompt: str = "") -> str:
        try:
            return next(left)
        except StopIteration:
            raise EOFError from None

    monkeypatch.setattr("builtins.input", reply)


def nothing_local(p: Provider) -> Offer:
    if p.local:
        raise OSError("not running")
    return Offer([f"model-{i:02}" for i in range(30)] + ["big", "big-fast"])


def test_flags_name_the_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    c = resolve(parse("--provider", "anthropic", "--model", "claude-x"))
    assert (c.name, c.model) == ("anthropic", "claude-x")
    assert resolve(parse("--adapter", "anthropic", "--model", "claude-x")) == c
    assert resolve(parse("--adapter", "script")).provider is None


@pytest.mark.parametrize(
    ("argv", "says"),
    [
        (["--model", "x"], "--provider"),
        (["--provider", "openai", "--model", "x"], "OPENAI_API_KEY"),
        (["--provider", "openai", "--base-url", "https://x.example/v1"], "already decides"),
        (["--base-url", "ftp://x", "--model", "m"], "not an http"),
        (["--base-url", "https://u:p@x.example/v1", "--model", "m"], "environment variable"),
        (["--base-url", "http://x.example/v1", "--api-key-env", "K", "--model", "m"], "without https"),
        ([], "no model chosen"),
    ],
)
def test_unusable_flags(argv: list[str], says: str) -> None:
    with pytest.raises(ValueError, match=says):
        resolve(parse(*argv))


def test_a_key_goes_only_to_its_own_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
    other = resolve(parse("--base-url", "http://127.0.0.1:9/v1", "--model", "m")).provider
    assert other is not None
    assert make_client(other).api_key == "unused"
    assert make_client(PROVIDERS["openai"]).api_key == "openai-key"
    monkeypatch.setenv("OPENAI_BASE_URL", "https://elsewhere.example/v1")
    assert make_client(PROVIDERS["openai"]).base_url.host == "api.openai.com"


def test_pick_by_number_search_and_exact_name(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MISTRAL_API_KEY", "k")
    answers(monkeypatch, "9", "1", "2")
    assert pick(None, nothing_local).model == "model-01"
    out = capsys.readouterr().out
    assert "1. Mistral" in out and "12 more" in out and "Anthropic (Claude): ANTHROPIC_API_KEY" in out

    answers(monkeypatch, "model-2", "3")
    assert pick(PROVIDERS["mistral"], nothing_local).model == "model-22"
    answers(monkeypatch, "big")  # also part of "big-fast"
    assert pick(PROVIDERS["mistral"], nothing_local).model == "big"
    answers(monkeypatch, "brand-new", "n", "brand-new", "y")
    assert pick(PROVIDERS["mistral"], nothing_local).model == "brand-new"


def test_pick_without_a_list(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(p: Provider) -> Offer:
        raise OSError("no route")

    monkeypatch.setenv("GROQ_API_KEY", "k")
    answers(monkeypatch, "typed-name")
    assert pick(PROVIDERS["groq"], broken).model == "typed-name"


def test_a_refused_key_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(p: Provider) -> Offer:
        exc = RuntimeError("secret detail")
        exc.status_code = 401  # type: ignore[attr-defined]
        raise exc

    monkeypatch.setenv("GROQ_API_KEY", "k")
    with pytest.raises(ValueError, match="refused the key in GROQ_API_KEY"):
        pick(PROVIDERS["groq"], refused)


def test_saved_choice(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XAI_API_KEY", "the-key")
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(picker, "_list", nothing_local)
    monkeypatch.setattr(pick, "__defaults__", (None, nothing_local))
    answers(monkeypatch, "1", "y")
    first = resolve(parse("--provider", "xai"))
    path = picker.saved_path()
    assert path.is_relative_to(tmp_path)
    assert "the-key" not in path.read_text()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert resolve(parse()) == first
    assert "Using your saved model" in capsys.readouterr().out
    # A benchmark asks again, and a key that has gone is named.
    answers(monkeypatch)
    with pytest.raises(ValueError, match="no model chosen"):
        resolve(parse(), use_saved=False)
    monkeypatch.delenv("XAI_API_KEY")
    with pytest.raises(ValueError, match="XAI_API_KEY"):
        resolve(parse())


def test_saved_custom_address_and_bad_files(tmp_path: Path) -> None:
    path = tmp_path / "d" / "model.json"
    assert load(path) is None
    c = Choice(custom("https://x.example/v1", "X_KEY"), "m")
    save(c, path)
    assert load(path) == c
    for bad in ("{", "[]", '{"provider": "nope", "model": "m"}', '{"provider": "openai", "model": ""}'):
        path.write_text(bad)
        with pytest.raises(ValueError, match="--pick"):
            load(path)


def test_offer_keeps_what_an_agent_can_use() -> None:
    def entry(id: str, created: int = 0, **extra: Any) -> Any:
        return SimpleNamespace(id=id, created=created, model_extra=extra)

    got = offer(
        [
            entry("old", 1),
            entry("models/new", 2),
            entry("text-embedding-3", 3),
            entry("plain", 4, supported_parameters=["temperature"]),
            entry("able", 5, supported_parameters=["tools"]),
            entry("no-tools", 6, capabilities={"function_calling": False}),
            entry("bad\x1b[2J", 7),
        ]
    )
    assert got == Offer(["able", "new", "old"], 4)


class _Service(BaseHTTPRequestHandler):
    """Stands in for a model service over real HTTP."""

    seen: list[tuple[str, str | None]] = []  # noqa: RUF012

    def do_GET(self) -> None:
        self.seen.append((self.path, self.headers.get("Authorization")))
        body = json.dumps({"object": "list", "data": [{"id": "m-1", "object": "model", "created": 1}]})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, format: str, *args: Any) -> None:
        pass


@pytest.fixture
def service() -> Iterator[str]:
    server = HTTPServer(("127.0.0.1", 0), _Service)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/v1"
    server.shutdown()
    server.server_close()


def test_models_command_asks_the_service(
    service: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(
        PROVIDERS, "groq", Provider("groq", "Groq", "openai-compatible", service, "GROQ_API_KEY")
    )
    assert main(["models", "--provider", "groq"]) == 1
    assert "set GROQ_API_KEY" in capsys.readouterr().out
    monkeypatch.setenv("GROQ_API_KEY", " key-1\n")
    assert main(["models", "--provider", "groq"]) == 0
    assert "groq m-1" in capsys.readouterr().out
    assert _Service.seen[-1] == ("/v1/models", "Bearer key-1")


def test_warden_problems_come_before_the_question(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answers(monkeypatch)  # asking anything fails the test
    assert main(["run", "--task", "x", "--ca", str(tmp_path / "none.pem")]) == 2
    assert "none.pem does not exist" in capsys.readouterr().err


def test_finds_the_connection_error_inside_groups() -> None:
    inner = httpx2.ConnectError("refused")
    assert _connection_error(ExceptionGroup("a", [ExceptionGroup("b", [inner])])) is inner
    expired = ssl.SSLError("certificate expired")
    assert _connection_error(ExceptionGroup("a", [expired])) is expired
    assert _connection_error(ExceptionGroup("a", [KeyError("bug")])) is None
