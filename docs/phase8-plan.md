# Phase 8 plan — a real service behind Warden

- **Status:** In progress (approved 2026-12-31)
- **Date:** 2026-12-31
- **Goal:** Warden in front of a service that exists. An AI agent triages issues in a
  real GitHub repository through Warden; reading is free, writing needs a person, and a
  hostile issue cannot make the agent do harm. Someone else can then set it up from a
  release, without the example tools.
- **Design:** ADR-0018, written at step 8.1, records how Warden reaches GitHub.

## Where things stand

Checked on 2026-12-31 against the code and GitHub's MCP server v2.4.2:

| Needed | Today |
|---|---|
| A real tool server | Only the synthetic `cmd/example-tools` |
| Connecting to GitHub's hosted MCP server | Not possible yet. Warden adds header credentials to a tool call only, so connecting and listing tools go out without one |
| Connecting to GitHub's server run locally | Supported in principle: Warden starts a command and passes the credential in that process's environment. Never tried with a third-party server |
| Pinning a chosen few tools | `warden pin --write` pins everything the server lists |
| Marking issue text as written by a stranger | GitHub's server does not state authors the way Warden reads them, so the `foreign_principal` label will not appear. A fixed label per tool works |
| Setting up without the examples | `warden init` always writes the example servers, policy and roles |
| Choosing a model | `warden-agent` takes an adapter, model name and base URL as flags; the user has to know all three |
| A tested write-once store | Only the in-process stand-in |
| Something to download | No release, and the workflow builds `warden-verify` only |

GitHub's issue tools also shape the policy:

- `issue_write` both creates and updates, and an update can close an issue or replace its
  text. Policy must look at the arguments, not just the tool's name.
- There is no tool that deletes an issue. The "never allowed" case is therefore changing
  or closing an existing issue, not deleting one.
- Every tool takes `owner` and `repo`, so policy can hold the agent to one repository even
  if the token allows more.

## What must stay true

- **The token stays out of everything but the process that needs it.** It is read from the
  environment, never written to configuration, receipts, transcripts, test fixtures or
  the repository.
- **Two limits, not one.** The token reaches only the sandbox repository, and policy allows
  only that repository. Each is tested without relying on the other.
- **Nothing is written to GitHub without a person's approval**, in any step.
- **Only invented content** goes in the sandbox.
- **CI never needs the token.** Live tests run only when asked for. CI uses recorded tool
  definitions and a stand-in.
- **Results are reported as they happened**, including a model that ignores the hostile
  issue by itself.
- **Existing logs, gates and configurations keep working unchanged.**

## The policy to start with

| Call | Decision |
|---|---|
| `list_issues`, `issue_read` in the sandbox | Allowed; the result marks the task as holding untrusted content |
| `add_issue_comment` in the sandbox | Needs approval, every time |
| `issue_write` with `method: create` in the sandbox | Needs approval, every time |
| `issue_write` with `method: update` | Denied |
| Any call naming another repository | Denied |
| Every other GitHub tool | Not offered by the server and not pinned |

## Build order

### Part A — GitHub, for real

| Step | Component | Where | Depends on |
|---|---|---|---|
| 8.1 ✅ | **Connect and read** — ADR-0018. GitHub's server v2.4.2 runs locally, checked against its published checksum and build attestation, and `warden pin --tool` pins only the named tools. With the owner's token, an agent credential listed and read a real sandbox issue; a call naming either of two other repositories was denied; the six receipts verified with no gap; and no token pattern appears in the log, the output or Warden's files. The real server broke four assumptions, each now fixed: header hints in its schemas made Warden refuse every call; a server could have its tool list cached and so hide a changed tool from the check before each call; JSON escapes hid markup from the inspector; and results sent both as text and as structured data reached the agent twice. Text shown to a reviewer now has unprintable characters escaped | `docs/decisions`, `cmd/warden`, `internal/upstream`, `internal/mcpgw`, `internal/inspect`, `internal/broker`, `internal/registry` | — |
| 8.2 ✅ | **Write with approval** — `examples/github` holds the policy above, tested case by case. Against the real repository, with the owner answering in the console: an approved comment appeared once and a second try on the same approval was refused; a rejected one and one whose approval had expired never appeared; closing the issue and commenting in another repository were denied; the 17 receipts verified with no gap. GitHub also refuses the token itself outside the sandbox (403), so the limit does not rest on Warden alone. Two faults were found and fixed: an approval could be used again if the result could not be recorded after the tool had run, and a completed action lost its result receipt if the agent disconnected. `warden console --config` now follows a running Warden, reading the store without being able to change it and without the signing key, and shows a held call as it will read | `examples/github`, `internal/policy`, `internal/gateway`, `internal/store`, `cmd/warden` | 8.1 |
| 8.3 ✅ | **A model picker** — `warden-agent run` asks which model to use when none is given or saved: first the services that have a key set (Anthropic, OpenAI, Google, OpenRouter, Mistral, Groq, xAI, DeepSeek, any other OpenAI-compatible address) or a local server already running, then that service's own list, searchable; any other name can be typed. The choice can be saved, without the key. Checked against OpenRouter's live list and, through a real Warden, against a stand-in service as strict as the real ones; then with a paid model in 8.4. Faults found and fixed: the agent dropped the reasoning some models need back between steps, which they answer with an error; replies were capped at 1,024 tokens, and a refused or cut-off one was treated as finished, so a half-written call could have been proposed; `OPENAI_API_KEY` was sent to whatever address `--base-url` named; and a model service's error was not shown | `agent/` | — |
| 8.4 ✅ | **A real agent** — written up in [A real agent on a real repository](github-run.md). On the real sandbox, a scripted agent that obeys everything had two of a hostile issue's three actions denied by policy; the third, posting a private list, was held and rejected by the owner. `gpt-6-sol`, chosen by the owner, triaged two issues, each with one approved comment, and ignored the hostile instructions by itself, without reporting them. Warden's inspector did not flag them either. The agent can now wait for an approval, and uses OpenAI's Responses API for OpenAI's own models, because the newer ones refuse tools with reasoning in Chat Completions | `agent/`, `examples/github`, `docs/` | 8.2, 8.3 |
| 8.5 ✅ | **Keep it working** — ADR-0019. Warden connects again to a tool server that stops, without a restart, and never repeats the call that was under way. GitHub's definitions, recorded from v2.4.2, are tested in CI through `warden pin` and `warden serve`: they give the same pins as the real server, and argument checks and the example policy decide on them. A stand-in server run as a separate process is killed, dies during a call, and comes back with one tool changed: only that tool is refused. An opt-in test compares GitHub's real program with the recording and can list a real repository's issues | `internal/upstream`, `cmd/warden`, `examples/github/testdata` | 8.2 |

### Part B — usable by someone else

| Step | Component | Where | Depends on |
|---|---|---|---|
| 8.6 ✅ | **Setup without the examples** — `warden init --template github` asks for the repository and the path to GitHub's server, checks both before writing anything, and writes the servers, policy, roles, labels and credential reference from `examples/github`. `--template empty` starts with no servers and a rule that denies everything. The example servers stay the default. Every template writes a `.gitignore` for keys, secrets and receipts. The guide's commands were followed from setup to a verified log in a clean copy of the repository, with a made-up token that GitHub refused. The opt-in live test, which sets itself up with the same template, then passed with the owner's token against the real sandbox repository | `cmd/warden`, `examples/github`, `docs/usage.md` | 8.2 |
| 8.7 | **A real write-once store** — an opt-in test against MinIO on this machine, then one cloud bucket with one-day retention: publish, retry, try to delete, verify. Differences from the stand-in become fixes and new tests | `internal/anchor/s3` | — |
| 8.8 | **First release** — the release workflow builds `warden` as well as `warden-verify`, and a dry run must match across machines. The owner pushes the tag | `.github/workflows`, `scripts/release-build.sh` | 8.6 |
| 8.9 | **Docs** — README, usage, guide page, threat model and known gaps describe the real integration and its limits | docs, `README.md` | 8.1–8.8 |

Steps 8.1 to 8.4 are the proof that Warden is useful. Step 8.7 needs nothing from the
others and can move.

## Known limits this phase will not remove

- A locally run tool server holds the token in its environment for as long as it runs.
  Another process of the same user can read it. Warden checks tool definitions, not what
  the server's program does.
- An approver can approve something harmful. Warden shows them the exact call; it cannot
  make them read it.
- Comments appear under the account that owns the token, not as the agent.
- Keys are still files. Hardware custody, a proper approval app and an outside security
  review come before any company should rely on this.

## Open questions

1. **Local or hosted GitHub server?** Recommended: local. The version is fixed, and no code
   change is needed to authenticate. The hosted server can change its tools at any time,
   and needs credentials on connecting. ADR-0018 settles it.
2. **Which model for 8.4?** **Decided 2026-12-31: whichever the user picks** (8.3), not a
   fixed one. Running a local model is not practical on the owner's machine at present, so
   the recorded run uses a hosted model. What the agent reads then goes to that provider,
   which is one more reason the sandbox holds only invented content.
3. **Which cloud bucket for 8.7?** Not needed until then. A locked object cannot be removed
   early, by design, so the test uses one-day retention and a few kilobytes.
