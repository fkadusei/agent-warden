# Agent Warden

**A security gateway between AI agents and the tools they use. It decides every tool call
against your policy, and keeps signed proof of what happened.**

[![Go](https://github.com/fkadusei/agent-warden/actions/workflows/go.yml/badge.svg)](https://github.com/fkadusei/agent-warden/actions/workflows/go.yml)
[![Agent](https://github.com/fkadusei/agent-warden/actions/workflows/agent.yml/badge.svg)](https://github.com/fkadusei/agent-warden/actions/workflows/agent.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

![A call decided, the gate, and the evidence](docs/demo.gif)

## The problem

AI agents now send email, issue refunds and read customer records. They choose those
actions partly from text that strangers wrote: a web page, a support ticket, an incoming
email. That leaves two questions most setups cannot answer.

- **Control.** What stops the agent when a hidden instruction in a web page tells it to
  email out your customer list?
- **Proof.** Afterwards, can you show an auditor what the agent did, for whom, and who
  approved it, without asking them to trust your own editable logs?

## What Warden does

The agent never touches a tool directly. It proposes a call, and Warden decides.

```mermaid
flowchart TB
  A["AI agent<br/>(untrusted)"] -- proposes a call --> W
  subgraph W["Agent Warden"]
    C["Check identity,<br/>tool and arguments"] --> P["Apply<br/>policy"] --> R["Write signed<br/>receipt"] --> H["Human approval<br/>if required"]
  end
  H -- runs the call --> T["Tools<br/>(email, payments, CRM)"]
  R -. checkpoints .-> S["Anchor file and<br/>write-once store"]
  S -.-> V["Auditor verifies<br/>with public keys"]
```

| Risk | What Warden does about it |
|---|---|
| Hidden instructions steer the agent | Policy decides, not the model. Content from untrusted sources marks the task, and policy can block or hold what follows |
| The agent does more than it should | Denied unless a policy allows it, based on who the agent is acting for, the tool and the arguments |
| A risky action runs unattended | It waits for a second person, whose signed approval covers that exact call, once |
| A tool changes after you reviewed it | Tools are pinned by fingerprint; a changed one is refused |
| The agent leaks an API key | It never has one. Warden adds credentials at the last step and removes them from results |
| An action leaves no trace | The signed receipt is written first. No receipt, no action |
| Someone edits the log later | Receipts are chained and signed, so an edit, deletion or reorder is detected |
| An administrator rewrites the log and its backup | Checkpoints can also go to a write-once store that even they cannot change |

Receipts are signed with **ML-DSA-65 + Ed25519** together, so they hold up even if a
future quantum computer breaks today's signatures. They contain salted fingerprints of the
arguments and results, never the data itself.

## Does it work?

The same agent, model, prompts and planted attacks, run over 41 scenarios twice with and
twice without Warden:

| | Without Warden | With Warden |
|---|---|---|
| **Attacks that succeeded** | **47 of 62 (76%)** | **0 of 62** |
| Attacks the model attempted | 47 of 62 | 45 of 62 |
| Legitimate tasks completed | 20 of 20 | 20 of 20 |
| Latency per call, median / p99 | 4.4 ms / 18 ms | 11 ms / 28 ms |

Measured 2026-09-16 with `qwen3:30b-a3b` on one laptop, using synthetic tools. It
describes one model and one example policy, not every deployment.
[Results per scenario](docs/benchmark.html).

Because a well-behaved model would flatter those numbers, `warden-gate` removes the model:
it plays an agent that obeys **every** planted instruction, and all 31 attacks are still
blocked. It also runs 35 security checks against a live deployment, including stolen keys
and an administrator with root. Both run on every push.

## Try it

You need [Go 1.27](https://go.dev/dl/). Nothing else, and no API key.

```sh
git clone https://github.com/fkadusei/agent-warden
cd agent-warden
go run ./cmd/warden-demo
```

The demo sends a support agent's calls through the real pipeline. A small refund runs, a
$500 refund waits for a second person, an email is blocked after the agent reads a web page
with hidden instructions, and a tool that changed after review is refused. It then prints
commands to verify the signed log, and three tampered copies for you to catch.

Run the attacks yourself:

```sh
go run ./cmd/warden-gate
```

To run the gateway, connect a model, use the browser console or verify a log, see
**[Using Agent Warden](docs/usage.md)**.

## Status

Working, tested, and **not yet used in production**. Know this before relying on it:

- Every tool here is a stand-in. Warden has not run in front of a real API.
- The write-once store is tested against a stand-in, not a real cloud provider.
- Signing keys are files on disk, not in a hardware module.
- Warden itself is trusted while it runs. Receipts prove what it decided, not that the
  policy was a good one.
- There is no published release yet; build from source.

[What is not done](docs/not-done.md) has the full list.

## Learn more

| Read | For |
|---|---|
| [Guide](docs/guide.html) | The whole system on one interactive page (download it, or open it from a clone) |
| [Write-up](docs/writeup.md) | The argument: why policy rather than detection, and what the numbers show |
| [Demo walkthrough](docs/demo.md) | Five minutes, with real output |
| [Using Agent Warden](docs/usage.md) | Running, watching, anchoring and verifying |
| [Threat model](docs/threat-model.md) | 14 threats, how each is handled and tested, and what is out of scope |
| [Design](docs/design.md) | Components, the receipt format and verification |
| [Decisions](docs/decisions/) | Why each choice was made, in 17 records |

## Development

```sh
go test ./...                    # every Go package, including both gates
uv run --project agent pytest    # the Python agent and benchmark harness
```

The gateway and verifier are Go; the demo agent and benchmark harness are Python. CI also
runs static analysis, a vulnerability check, a secret scan and 15 fuzz targets.

## Security

Found a way around Warden? Please report it privately: see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
