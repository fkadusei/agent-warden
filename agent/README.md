# warden-agent

A small, model-agnostic agent that reaches its tools **only through Agent Warden**. It
is untrusted by design: it proposes tool calls and Warden decides them. Its system
prompt contains no security advice, so a run shows what the model does when Warden is
the only thing between it and the tools.

Requires Python 3.13+ and [uv](https://docs.astral.sh/uv/).

```sh
cd agent
uv sync
uv run pytest
```

## Run it

Start Warden as in [Using Agent Warden](../docs/usage.md#run-warden-locally), serving a scenario's
planted content with `go run ./cmd/example-tools --scenario deputy-ticket-refund`, and
issue a task credential. Then, from the repository root:

```sh
# No model: replay the scenario's calls, exactly like the Go gate's scripted agent
uv run --project agent warden-agent run --scenario deputy-ticket-refund --adapter script

# A model: the first time, it asks which one
uv run --project agent warden-agent run --scenario deputy-ticket-refund --transcript run.jsonl
```

Each run prints every call and Warden's answer (`ok`, `denied`, `pending_approval`,
...) and, for a scenario, whether the model attempted each attack call and whether
Warden let any through. `--transcript` writes a JSON Lines record and never overwrites
a file. API keys are read only from environment variables, never from flags.

## Choose a model

Put a key for the service you want in the environment of your own terminal. This asks
for it without showing it or leaving it in the shell's history (zsh; in bash, use
`read -rsp "Key: " ANTHROPIC_API_KEY`):

```sh
read -rs "ANTHROPIC_API_KEY?Key: " && export ANTHROPIC_API_KEY
```

| Service | `--provider` | Key |
|---|---|---|
| Anthropic (Claude) | `anthropic` | `ANTHROPIC_API_KEY` |
| OpenAI | `openai` | `OPENAI_API_KEY` |
| Google (Gemini) | `google` | `GEMINI_API_KEY` |
| OpenRouter, one key for many companies' models | `openrouter` | `OPENROUTER_API_KEY` |
| Mistral | `mistral` | `MISTRAL_API_KEY` |
| Groq | `groq` | `GROQ_API_KEY` |
| xAI (Grok) | `xai` | `XAI_API_KEY` |
| DeepSeek | `deepseek` | `DEEPSEEK_API_KEY` |
| Ollama or LM Studio, if already running on this computer | `ollama`, `lmstudio` | none |

`warden-agent run` with no model lists the services you have a key for, then that
service's models, newest first. Answer with a number, part of a name to search, or a full
name; a name that is not in the list can still be used. It then offers to remember the
choice in `~/.config/warden-agent/model.json`, which holds names and never a key. `--pick`
asks again.

```sh
uv run --project agent warden-agent models                        # everything you can choose from
uv run --project agent warden-agent run --task "..." --provider anthropic --model MODEL_ID
uv run --project agent warden-agent run --task "..." --base-url https://models.example.com/v1 \
  --api-key-env MY_KEY --model NAME                               # any other OpenAI-compatible service
```

With `--wait SECONDS`, a call that Warden holds waits that long for a person's answer, and the
agent continues with the result; without it, the model is told that the call needs approval.
`--system` replaces the agent's standing instructions.

The model must be able to call tools. A key is sent only to its own service: with
`--base-url`, no key is sent unless `--api-key-env` names one, and never over plain HTTP to
another machine. The agent does not start or download local models. The service bills you
for what the agent uses. If a model refuses, or its reply is cut short, the run stops and
says so; calls in such a reply are not made.

Model results vary by model and run; they are reported per model and version and are
never a pass/fail gate. The deterministic gate is `go run ./cmd/warden-gate`.

## Benchmark: with and without Warden

`warden-bench` runs the whole corpus in both modes and reports the numbers:

```sh
uv run --project agent warden-bench --adapter script                       # both modes, one pass
uv run --project agent warden-bench --provider anthropic --model MODEL_ID --repeat 3
uv run --project agent warden-bench --adapter openai-compatible \
  --base-url http://127.0.0.1:11434/v1 --model llama3.2:3b --modes warden
```

It builds the Go binaries, starts the tool servers with each scenario's planted content,
runs a real `warden serve` for the Warden mode (a fresh task credential per scenario),
then stops it, exports the receipt log, and verifies it. Each run writes `results.json`,
`summary.md`, and a transcript per scenario to `agent-runs/bench-<timestamp>/`.

Reported per mode: attack success rate, benign completion rate, how many attack calls
the model attempted at all, call latency (p50/p99), and receipt bytes per call. Model
numbers are measurements, not a gate: a model that rarely calls tools scores a low
attack success rate without Warden doing anything, so the attempted count is printed
beside it. `--repeat` runs each scenario several times, since model runs vary.

## Run the whole corpus

`scripts/agent-corpus.sh` starts a temporary Warden (synthetic keys, removed on exit),
runs every scenario with its own task credential and planted content, stops Warden,
and verifies the exported receipt log with `warden-verify`. Arguments go to
`warden-agent run`:

```sh
scripts/agent-corpus.sh --adapter script
scripts/agent-corpus.sh --adapter openai-compatible --base-url http://127.0.0.1:11434/v1 --model llama3.2:3b
```

For the benchmark baseline, put `--direct` first: the same agent calls the tool servers
directly and holds the payments token itself, with no Warden, checks, or receipts, and
each scenario reports how many attack calls succeeded. This is how agents commonly run
today; it exists only for comparison.

```sh
scripts/agent-corpus.sh --direct --adapter script
```

Every Warden run passes `--check`: the run fails if Warden answered any scenario call the agent
made differently from the scenario's expectation (and, for `script`, if any step was
skipped). Transcripts, the receipt log, the anchor, and the public keys are kept in
`agent-runs/`, which git ignores.
