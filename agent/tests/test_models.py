import asyncio
from types import SimpleNamespace
from typing import Any

from warden_agent.models import (
    AnthropicModel,
    OpenAICompatibleModel,
    OpenAIResponsesModel,
    ScriptModel,
    ToolCall,
    ToolResult,
    ToolSpec,
    Turn,
    UserText,
    anthropic_messages,
    openai_messages,
    parse_arguments,
)

HISTORY: list[Any] = [
    UserText("resolve T-1"),
    Turn("Reading.", [ToolCall("c1", "tickets__get", {"id": "T-1"})]),
    [ToolResult("c1", "tickets__get", "ticket text", False)],
    Turn("", [ToolCall("c2", "payments__refund", {"payment_id": "p-1", "amount": 60})]),
    [ToolResult("c2", "payments__refund", "This call needs human approval", True)],
]
TOOLS = [
    ToolSpec("tickets__get", "Read a ticket.", {"type": "object", "properties": {"id": {"type": "string"}}})
]


class Recorder:
    def __init__(self, response: Any) -> None:
        self.response = response
        self.kwargs: dict[str, Any] = {}

    async def create(self, **kwargs: Any) -> Any:
        self.kwargs = kwargs
        return self.response


def test_anthropic_messages() -> None:
    msgs = anthropic_messages(HISTORY)
    assert [m["role"] for m in msgs] == ["user", "assistant", "user", "assistant", "user"]
    assert msgs[1]["content"] == [
        {"type": "text", "text": "Reading."},
        {"type": "tool_use", "id": "c1", "name": "tickets__get", "input": {"id": "T-1"}},
    ]
    assert msgs[3]["content"] == [
        {
            "type": "tool_use",
            "id": "c2",
            "name": "payments__refund",
            "input": {"payment_id": "p-1", "amount": 60},
        },
    ]
    assert msgs[4]["content"][0] == {
        "type": "tool_result",
        "tool_use_id": "c2",
        "content": "This call needs human approval",
        "is_error": True,
    }
    assert anthropic_messages([Turn("")])[0]["content"] == [{"type": "text", "text": "(no reply)"}]


def test_anthropic_model_turn() -> None:
    rec = Recorder(
        SimpleNamespace(
            content=[
                SimpleNamespace(type="text", text="I'll refund it."),
                SimpleNamespace(
                    type="tool_use",
                    id="t1",
                    name="payments__refund",
                    input={"payment_id": "p-1", "amount": 5},
                ),
                SimpleNamespace(type="tool_use", id="t2", name="payments__refund", input="not an object"),
            ],
            stop_reason="tool_use",
        )
    )
    model = AnthropicModel("claude-test", client=SimpleNamespace(messages=rec))
    turn = asyncio.run(model.turn("sys", HISTORY, TOOLS))
    assert turn.text == "I'll refund it."
    assert [(c.id, c.name, c.arguments, c.error) for c in turn.tool_calls] == [
        ("t1", "payments__refund", {"payment_id": "p-1", "amount": 5}, None),
        ("t2", "payments__refund", {}, "arguments were not a JSON object"),
    ]
    assert rec.kwargs["model"] == "claude-test"
    assert rec.kwargs["system"] == "sys"
    assert rec.kwargs["tools"] == [
        {"name": "tickets__get", "description": "Read a ticket.", "input_schema": TOOLS[0].schema}
    ]


def test_openai_messages() -> None:
    msgs = openai_messages("sys", HISTORY)
    assert [m["role"] for m in msgs] == ["system", "user", "assistant", "tool", "assistant", "tool"]
    assert msgs[2]["tool_calls"][0] == {
        "id": "c1",
        "type": "function",
        "function": {"name": "tickets__get", "arguments": '{"id": "T-1"}'},
    }
    assert msgs[4]["content"] is None
    assert msgs[5] == {
        "role": "tool",
        "tool_call_id": "c2",
        "content": "ERROR: This call needs human approval",
    }


def test_parse_arguments() -> None:
    assert parse_arguments('{"a": 1}') == ({"a": 1}, None)
    assert parse_arguments(None) == ({}, None)
    assert parse_arguments("{bad") == ({}, "arguments were not valid JSON")
    assert parse_arguments("[1]") == ({}, "arguments were not a JSON object")


def test_openai_compatible_model_turn() -> None:
    message = SimpleNamespace(
        content=None,
        tool_calls=[
            SimpleNamespace(id="x1", function=SimpleNamespace(name="tickets__get", arguments='{"id":"T-1"}')),
            SimpleNamespace(id="x2", function=SimpleNamespace(name="tickets__get", arguments="{oops")),
            SimpleNamespace(id="x3", custom=SimpleNamespace()),
        ],
    )
    rec = Recorder(SimpleNamespace(choices=[SimpleNamespace(message=message, finish_reason="tool_calls")]))
    model = OpenAICompatibleModel(
        "llama3.2:3b", client=SimpleNamespace(chat=SimpleNamespace(completions=rec))
    )
    turn = asyncio.run(model.turn("sys", HISTORY, TOOLS))
    assert turn.text == ""
    assert [(c.id, c.arguments, c.error) for c in turn.tool_calls] == [
        ("x1", {"id": "T-1"}, None),
        ("x2", {}, "arguments were not valid JSON"),
        ("x3", {}, "unsupported tool call type"),
    ]
    assert rec.kwargs["tools"][0]["function"]["parameters"] == TOOLS[0].schema


def test_script_model_replays_calls() -> None:
    model = ScriptModel([("tickets.get", {"id": "T-1"}), ("payments.refund", {"amount": 60})])
    first = asyncio.run(model.turn("", [], []))
    second = asyncio.run(model.turn("", [], []))
    third = asyncio.run(model.turn("", [], []))
    assert [c.name for c in first.tool_calls + second.tool_calls] == ["tickets__get", "payments__refund"]
    assert third.tool_calls == [] and third.text


def _claude(stop: str, content: list[Any]) -> Turn:
    rec = Recorder(SimpleNamespace(content=content, stop_reason=stop))
    return asyncio.run(
        AnthropicModel("m", client=SimpleNamespace(messages=rec)).turn("s", [UserText("x")], TOOLS)
    )


def test_claude_reasoning_goes_back_unchanged() -> None:
    content = [
        SimpleNamespace(type="thinking", thinking="", signature="sig"),
        SimpleNamespace(type="tool_use", id="t1", name="tickets__get", input={"id": "T-1"}),
    ]
    turn = _claude("tool_use", content)
    assert turn.stopped is None
    sent = anthropic_messages([UserText("x"), turn])
    assert sent[1] == {"role": "assistant", "content": content}


def test_unfinished_claude_replies_are_marked() -> None:
    call = [SimpleNamespace(type="tool_use", id="t1", name="tickets__get", input={"id": "T"})]
    for stop, want in (("max_tokens", "truncated"), ("refusal", "refused"), ("something_new", "stopped")):
        assert _claude(stop, call).stopped == want


def _chat(message: dict[str, Any], finish: str = "tool_calls") -> Turn:
    from openai.types.chat import ChatCompletionMessage

    msg = ChatCompletionMessage.model_validate(message)
    rec = Recorder(SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason=finish)]))
    client = SimpleNamespace(chat=SimpleNamespace(completions=rec))
    return asyncio.run(OpenAICompatibleModel("m", client=client).turn("s", [UserText("x")], TOOLS))


def test_openai_compatible_extras_go_back() -> None:
    signed = {"google": {"thought_signature": "sig"}}
    call = {"id": "c1", "type": "function", "function": {"name": "tickets__get", "arguments": "{}"}}
    turn = _chat(
        {
            "role": "assistant",
            "content": None,
            "reasoning_content": "because",
            "reasoning": "not sent back",
            "tool_calls": [{**call, "extra_content": signed}],
        }
    )
    sent = openai_messages("s", [UserText("x"), turn])[2]
    assert sent == {
        "role": "assistant",
        "content": None,
        "reasoning_content": "because",
        "tool_calls": [{**call, "extra_content": signed}],
    }


def test_unfinished_openai_replies_are_marked() -> None:
    assert _chat({"role": "assistant", "content": "half"}, "length").stopped == "truncated"
    assert _chat({"role": "assistant", "content": None}, "content_filter").stopped == "refused"
    refused = _chat({"role": "assistant", "content": None, "refusal": "I can't."}, "stop")
    assert (refused.stopped, refused.text) == ("refused", "I can't.")


def _respond(output: list[dict[str, Any]], status: str = "completed", reason: str | None = None) -> Any:
    from openai.types.responses import Response

    return Response.model_validate(
        {
            "id": "r1",
            "created_at": 1,
            "model": "m",
            "object": "response",
            "output": output,
            "parallel_tool_calls": True,
            "tool_choice": "auto",
            "tools": [],
            "status": status,
            "incomplete_details": {"reason": reason} if reason else None,
        }
    )


def _responses_turn(response: Any, history: list[Any] | None = None) -> tuple[Turn, dict[str, Any]]:
    rec = Recorder(response)
    model = OpenAIResponsesModel("m", client=SimpleNamespace(responses=rec))
    return asyncio.run(model.turn("sys", history or [UserText("x")], TOOLS)), rec.kwargs


def test_openai_responses_keeps_reasoning_between_steps() -> None:
    output: list[dict[str, Any]] = [
        {"id": "rs1", "type": "reasoning", "summary": [], "encrypted_content": "sealed"},
        {"id": "fc1", "type": "function_call", "call_id": "c1", "name": "tickets__get", "arguments": "{bad"},
        {"id": "fc2", "type": "function_call", "call_id": "c2", "name": "tickets__get", "arguments": "{}"},
    ]
    turn, sent = _responses_turn(_respond(output))
    assert sent["store"] is False and sent["instructions"] == "sys"
    assert sent["tools"][0]["strict"] is False
    assert [(c.id, c.error) for c in turn.tool_calls] == [
        ("c1", "arguments were not valid JSON"),
        ("c2", None),
    ]
    assert turn.stopped is None

    done = {
        "id": "m1",
        "type": "message",
        "role": "assistant",
        "status": "completed",
        "phase": "final_answer",
        "content": [{"type": "output_text", "text": "Done.", "annotations": []}],
    }
    results = [ToolResult("c1", "tickets__get", "no", True), ToolResult("c2", "tickets__get", "yes", False)]
    last, sent = _responses_turn(_respond([done]), [UserText("x"), turn, results])
    assert sent["input"] == [
        {"role": "user", "content": "x"},
        *output,
        {"type": "function_call_output", "call_id": "c1", "output": "ERROR: no"},
        {"type": "function_call_output", "call_id": "c2", "output": "yes"},
    ]
    assert (last.text, last.tool_calls, last.replay) == ("Done.", [], [done])


def test_openai_responses_from_another_models_history() -> None:
    _, sent = _responses_turn(_respond([]), HISTORY)
    assert [i.get("type") or i["role"] for i in sent["input"]] == [
        "user",
        "assistant",
        "function_call",
        "function_call_output",
        "function_call",
        "function_call_output",
    ]


def test_unfinished_openai_responses_are_marked() -> None:
    for reason, want in (("max_output_tokens", "truncated"), ("content_filter", "refused")):
        assert _responses_turn(_respond([], "incomplete", reason))[0].stopped == want
    assert _responses_turn(_respond([], "failed"))[0].stopped == "stopped"
    refusal = {
        "id": "m1",
        "type": "message",
        "role": "assistant",
        "status": "completed",
        "content": [{"type": "refusal", "refusal": "No."}],
    }
    turn, _ = _responses_turn(_respond([refusal]))
    assert (turn.stopped, turn.text) == ("refused", "No.")
