# Using Agent Warden

How to run the gateway, drive it with an agent, watch it, and verify what it recorded.
Every command runs from the repository root and needs Go 1.27. For a first look, start
with `go run ./cmd/warden-demo`.

- [Run Warden locally](#run-warden-locally)
- [Watch it in a browser](#watch-it-in-a-browser)
- [Verify a receipt log](#verify-a-receipt-log)
- [Anchor checkpoints off the host](#anchor-checkpoints-off-the-host)
- [Connect a real tool server](#connect-a-real-tool-server)

## Run Warden locally

This runs the real gateway: agents connect over MCP with mutual TLS, calls go to
separate tool servers, and an approver signs from another command. Use two terminals,
both in the repository root.

**Terminal 1 — set up and start the servers**

```sh
go run ./cmd/warden init                      # creates warden-local/ (keys are 0600)
EXAMPLE_PAYMENTS_TOKEN=demo go run ./cmd/example-tools &
go run ./cmd/warden pin                       # review the tools...
go run ./cmd/warden pin --write               # ...then pin them
go run ./cmd/warden add-approver --id bob@tenant-a --out warden-local/bob.key
WARDEN_SECRET_PAYMENTS=demo go run ./cmd/warden serve
```

**Terminal 2 — act as the agent and the approver**

```sh
go run ./cmd/warden issue-task --agent support-agent-7 --principal alice@tenant-a \
  --task ticket-4821 --out warden-local/agent        # valid for 15 minutes
go run ./cmd/warden call --list
go run ./cmd/warden call --tool payments.refund --args '{"payment_id":"p-10","amount":500}'
#   -> needs human approval ... Decision receipt #N
go run ./cmd/warden approve --key warden-local/bob.key --id bob@tenant-a
go run ./cmd/warden approve --key warden-local/bob.key --id bob@tenant-a --decision N
go run ./cmd/warden call --tool warden.resume --args '{"decision_seq":N}'
go run ./cmd/warden call --tool web.fetch --args '{"url":"https://shop.example"}'
go run ./cmd/warden call --tool mail.send --args '{"to":"x@tenant-a.example","body":"hi"}'
#   -> Denied by Warden (rule "no_email_while_tainted")
```

Stop `serve` with Ctrl+C (it writes a final checkpoint), then check the evidence:

```sh
go run ./cmd/warden export --out warden-local/receipts.jsonl   # prints the verify command
```

`warden-local/` holds private keys and is ignored by git; delete it to start over.

**Rotate the signing key.** Stop `serve` first — it holds both the key and the log:

```sh
go run ./cmd/warden rotate-key --kid warden-e2    # certifies the new key and hands over
go run ./cmd/warden revoke-key --kid warden-e1    # only after a key is compromised
```

`rotate-key` writes the incoming key 0600, adds its public half to `keys.json`, and
updates `warden.json`, so the next `serve` picks it up. The chain continues: the handover
is a receipt in the log, and `warden-verify --root warden-local/pki/ca.pem` follows it
from the key the chain began with. `revoke-key` is effective from the last anchored
checkpoint and needs the root's key, which a real deployment keeps offline (ADR-0016).

**Serve a scenario.** `scenarios/` holds attack and benign scenarios (planted
instructions, another tenant's ticket, customer data leaving). Start the tools with
`go run ./cmd/example-tools --scenario deputy-ticket-refund` and the read-only tools
return that scenario's planted content; `--list` shows them all. Each file lists the
calls a compromised agent would make and the outcome Warden must produce.

**Drive it with a model.** [`agent/`](../agent/README.md) is a model-agnostic Python agent
that reaches tools only through Warden. Give it a key for the model service you use
(Anthropic, OpenAI, Google, OpenRouter and others, or any OpenAI-compatible address) and it
lists that service's models for you to [choose from](../agent/README.md#choose-a-model).
`warden-bench` runs the
whole corpus with and without Warden and writes the table in the README. `--adapter script`
replays a scenario's calls with no model at all.

## Watch it in a browser

While Warden is running, in another terminal:

```sh
go run ./cmd/warden console --config warden-local/warden.json \
  --key warden-local/bob.key --id bob@tenant-a        # omit both to stay read-only
```

Open the link it prints. The page follows the running Warden: what it decided, what is
waiting for a person, and whether the log still verifies. Approve or reject a held call
with a button. Each call is shown as it will read, with any character that does not print
spelled out, and the exact JSON is one click away.

The console reads the receipt store without being able to change it and never loads the
receipt-signing key. To view an exported log instead, for example on another machine,
pass `--log`, `--chain` and `--keys`.

It is an operator tool, not a service (ADR-0015): it binds to loopback, the printed link
carries a one-off token that every API call requires, and it can only approve when you
pass an approver key — without `--key` it is read-only. Approvals go through the same
path as `warden approve`: the arguments are checked against the decision receipt's
commitment and the call digest is computed locally, so a compromised Warden cannot get a
different call signed. While it runs, the approver key is in its memory; don't leave it
running with a key on a shared machine.

## Verify a receipt log

```sh
CGO_ENABLED=0 go build -trimpath -o bin/warden-verify ./cmd/warden-verify
bin/warden-verify --log receipts.jsonl --chain CHAIN_ID --keys trusted-keys.json --anchor anchor.jsonl
```

Exit status is `0` when the log verifies, `1` when verification fails, and `2` for usage
or file errors. Add `--json` for machine-readable output.

If the chain has ever rotated its signing key, add `--root warden-local/pki/ca.pem`. The
log's own `key_rotation` receipts then introduce each later key, each checked against the
root before it is trusted to sign anything, so `--keys` need only hold the key the chain
began with. Without `--root` a rotated log fails closed rather than verifying against a
key nothing vouched for. Add `--revocations revocations.jsonl` to enforce published
revocations as well: each is matched to the anchored checkpoint it names before it
condemns anything, and receipts signed from that checkpoint onward are refused while
everything the checkpoint covers still verifies (ADR-0016).

If Warden was configured with a timestamp authority (`tsa.url`), add
`--tsa-tokens tokens.jsonl --tsa-roots tsa-roots.pem`: each anchored checkpoint's
RFC 3161 timestamp is checked against the exact anchored bytes, and the report names the
earliest. That is evidence about *when* a checkpoint existed from a party other than
Warden, so a Warden that backdates its own clock is caught. The authority signs with its
own classical key, so this is not part of the post-quantum guarantee (ADR-0014).

## Anchor checkpoints off the host

By default checkpoints go to a file beside the log, so someone with root on Warden's host
could rewrite both. To close that, also send them to an S3-compatible bucket with
**Object Lock**, where a locked version cannot be changed or deleted until its retention
ends (ADR-0017). The bucket must be created with Object Lock enabled.

Add this to `warden.json`:

```json
"anchor_store": {
  "endpoint": "https://s3.eu-west-1.amazonaws.com",
  "region": "eu-west-1",
  "bucket": "example-warden-anchors",
  "prefix": "warden",
  "retention_days": 365
}
```

Set `"path_style": true` for stores that put the bucket in the URL path, as most local
ones do. The access key comes only from the environment, and needs only `PutObject` and
`GetObject` under the prefix:

```sh
export WARDEN_ANCHOR_ACCESS_KEY_ID=...
export WARDEN_ANCHOR_SECRET_ACCESS_KEY=...
```

Locks use **compliance mode**: nobody, the account's root user included, can shorten
them. Choose `retention_days` with that in mind, and try a short one first.

If the store cannot be reached, calls carry on, the anchor file still gets every
checkpoint, and Warden reports the failure and retries the newest checkpoint.

**As an auditor**, read the store yourself, with your own read-only key in the same two
variables. It needs `ListBucketVersions`, `GetObject`, `GetObjectVersion` and
`GetObjectRetention`. Get the bucket name from somewhere other than the operator, such as
a contract:

```sh
bin/warden-verify --log receipts.jsonl --chain CHAIN_ID --keys trusted-keys.json \
  --store-endpoint https://s3.eu-west-1.amazonaws.com --store-region eu-west-1 \
  --store-bucket example-warden-anchors --store-prefix warden
```

Add `--anchor anchor.jsonl` to check the file as well; the two must agree. The report says
how many receipts the store does not cover yet, and lists any attempt to hide a
checkpoint. A store that breaks a rule exits `1`; one that cannot be read exits `2`.

This has been tested against an in-process stand-in for the S3 API, **not yet against a
real provider**.

## Connect a real tool server

Warden works with any MCP tool server that takes its credential from an environment
variable or from a header on each call. This example lets an agent triage the
issues of one GitHub repository (ADR-0018). Use a test repository.

**1. Get GitHub's server.** Download v2.4.2 for your platform from
[its releases](https://github.com/github/github-mcp-server/releases/tag/v2.4.2), and check
it before unpacking:

```sh
shasum -a 256 -c --ignore-missing github-mcp-server_2.4.2_checksums.txt
gh attestation verify github-mcp-server_Darwin_arm64.tar.gz -R github/github-mcp-server
```

**2. Create a token** on GitHub: fine-grained, for that repository only, with Issues as
its only added permission.

**3. Set Warden up** and copy in the example's policy and credential reference:

```sh
go run ./cmd/warden init --dir warden-github
cp examples/github/policy.cedar examples/github/broker.json warden-github/
```

In `warden-github/policy.cedar`, replace `YOUR-NAME` and `YOUR-TEST-REPO`. In
`warden-github/warden.json`, replace `servers`, `roles` and `taint`, and remove
`tool_taint`:

```json
"roles": { "alice@tenant-a": ["triage"] },
"taint": { "github": "external" },
"servers": [
  { "name": "github",
    "command": ["/full/path/to/github-mcp-server", "stdio", "--toolsets", "",
                "--tools", "list_issues,issue_read,add_issue_comment,issue_write"] }
]
```

The policy decides:

| Call | Decision |
|---|---|
| List or read issues | Allowed |
| Comment, or open a new issue | Held for a person, every time |
| Edit, close or reopen an issue | Denied, even with approval |
| Anything in another repository | Denied |

`broker.json` names where the token comes from. It never holds the token.

**4. Review and pin the tools.** Listing them needs no real token. `--details` prints each
full definition. To pin only some of them, name them with `--tool`:

```sh
export WARDEN_SECRET_GITHUB=unused
go run ./cmd/warden pin --config warden-github/warden.json --details
go run ./cmd/warden pin --config warden-github/warden.json \
  --tool github/list_issues,github/issue_read,github/add_issue_comment,github/issue_write --write
```

**5. Start Warden** after adding an approver as above. In zsh, this asks for the token
without showing it or saving it in your history:

```sh
(read -rs "WARDEN_SECRET_GITHUB?GitHub token: " && export WARDEN_SECRET_GITHUB &&
  go run ./cmd/warden serve --config warden-github/warden.json)
```

Then issue a task credential and call the tools as the agent, as in
[Run Warden locally](#run-warden-locally), and answer held calls in the
[console](#watch-it-in-a-browser). Comments appear under the account that owns the token.
To put a real agent on it, and an issue that tries to take the agent over, see
[A real agent on a real repository](github-run.md).

**If GitHub's server stops,** Warden starts it again at the next call and says so in its
terminal. A call that was under way is not repeated: check on GitHub whether it acted.

**To update GitHub's server,** check and unpack the new version as in step 1, and restart
Warden. Tools whose definitions changed are refused, and Warden lists them, until you
review and pin them as in step 4 and restart Warden. Keep the program where only you can
write: Warden checks the tools' definitions, not the program itself.

The repository's tests use GitHub's definitions recorded from v2.4.2. To compare them with
the program you have, which needs no token:

```sh
WARDEN_LIVE_GITHUB_SERVER=/full/path/to/github-mcp-server go test -v -run TestLiveGitHub ./cmd/warden
```

With `WARDEN_LIVE_GITHUB_REPO=owner/name` and `WARDEN_SECRET_GITHUB` set too, it also lists
that repository's issues through Warden. It changes nothing on GitHub.
