# Design

- **Status:** Draft for review
- **Date:** 2026-09-14
- **Threat model:** [`threat-model.md`](threat-model.md) (threat IDs `W1`–`W14`
  are referenced below)

---

## 1. The idea in one paragraph

An agent proposes a tool call. Warden decides whether it happens, performs it with
credentials the agent never sees, inspects what comes back, and — before and after
— writes receipts. Each receipt is signed with a hybrid post-quantum signature and
linked to the one before it. Periodically, Warden publishes a signed checkpoint to
somewhere it doesn't control. Anyone with the public key and a checkpoint can run
`warden-verify` and know that the record is authentic, in order, and complete up to
that checkpoint.

## 2. Components

| Component | Job | Threats |
|---|---|---|
| **Gateway** | The only path from agent to tools. Speaks MCP to the agent: stateless Streamable HTTP over mutual TLS 1.3, where the client certificate is the agent's task credential; pinned tools appear as `server.tool`, plus `warden.resume` (ADR-0011, `internal/mcpgw`). Reaches tool servers as an MCP client (`internal/upstream`). | W7 |
| **Identity** | Issues a short-lived, task-scoped X.509 credential naming the agent, the principal, and the task. Expires with the task. | W3, W4 |
| **Policy** | Deny-by-default decision on principal + agent + tool + arguments + taint state → `allow` / `deny` / `require_approval`. | W1, W2, W4 |
| **Approvals** | Single-use approvals bound to a call digest and a distinct approver. | W6 |
| **Credential broker** | Injects tool credentials at execution; the agent never holds them. Bindings map a server (or one tool) to an HTTP header or stdio environment variable, read from `WARDEN_SECRET_*` variables or owner-only regular files. A missing secret refuses the call; values print as `[REDACTED]`; `Scrub` removes credentials a tool echoes back (`internal/broker`). | W3 |
| **Tool registry** | Pins each tool manifest by digest. | W5 |
| **Output inspector** | Tags results with a taint source; flags instruction-like content. | W1 |
| **Receipt log** | Write-ahead, signed, hash-chained receipts. | W8, W9, W13, W14 |
| **Checkpointer** | Signed checkpoints, sent to an external anchor. | W10, W11 |
| **Signer** | Holds receipt signing keys behind an interface (`composite.Signer`). A 0600 key file is the only implementation; PKCS#11 / KMS is a later phase. | W11, W12 |
| **`warden-verify`** | Standalone offline verifier. Needs only public keys and checkpoints. | W9–W14 |
| **Demo agent + tools** | A small agent and synthetic tools (email, payments, repo, CRM) for the demo and benchmark. | — |

## 3. The life of one tool call

```
agent ──propose(call)──► Gateway
                           │ 1. identify   task credential → (agent, principal, task)
                           │ 2. pin        tool manifest digest matches registry?
                           │    check      args fit the pinned input schema? (ADR-0013)
                           │ 3. decide     policy(principal, agent, tool, args, taint)
                           │ 4. RECEIPT    type=decision   ◄── durably written before anything runs
                           │ 5. approve    if require_approval: wait for approval receipt
                           │ 6. execute    broker injects tool credential, calls tool
                           │ 7. inspect    tag result with taint source, flag instructions
                           │ 8. RECEIPT    type=result
agent ◄──result (tagged)───┘
```

**Write-ahead rule (ADR-0004):** step 4 must succeed before step 6 may start. If
the log is unavailable, the call is refused.

**Implemented in `internal/gateway`** as `Call`, `Pending`, `Approve`, and `Resume`:

- A rejected task credential, or a tool server that can't describe the tool, returns an
  error with **no receipt**, because the request can't be attributed or described.
- Unpinned or changed tools are denied with rule `tool_unpinned` or `tool_changed`;
  arguments that don't fit the pinned input schema (or a schema that can't be used)
  with `invalid_arguments` (ADR-0013); arguments policy can't evaluate with
  `invalid_input`. Every denial is receipted and nothing runs.
- Arguments and results are committed, and their openings stored, before the receipt
  that carries the commitment is written.
- Approved calls run only through `Resume`, with a credential for the same agent,
  principal, and task, before the approval expires. The manifest is checked again
  just before execution, so a tool changed after approval is not run.
- A missing credential, a changed tool, or a tool error still writes a result receipt
  with status `error`. If a result receipt can't be written, the result is withheld.
- Receipt timestamps are assigned under one lock, so concurrent calls keep a valid
  chain (tested with the race detector).

`go run ./cmd/warden-demo` runs a 13-step scenario through this pipeline and writes a
log that `warden-verify` checks.

## 4. The receipt

### 4.1 Payload

Receipts are JSON, canonicalized with **RFC 8785 (JCS)** before hashing and
signing, so the same receipt always produces the same bytes.

```json
{
  "v": 1,
  "domain": "agent-warden/receipt/v1",
  "chain_id": "01J9Z3…",
  "seq": 1042,
  "prev": "sha256:9f2c…",
  "ts": "2026-09-14T15:04:05.123Z",
  "type": "decision",
  "task_id": "01J9Z4…",
  "actor": { "agent": "cert-sha256:ab12…", "principal": "alice@tenant-a" },
  "call": {
    "tool": "payments.refund",
    "manifest": "sha256:77e1…",
    "args_commitment": "sha256:c0ff…"
  },
  "decision": {
    "result": "require_approval",
    "policy_revision": "sha256:4d5e…",
    "rule": "refund_over_limit",
    "taint": ["web:example.org"]
  }
}
```

| Field | Purpose | Threat |
|---|---|---|
| `domain`, `chain_id`, `task_id` | Prevent splicing a receipt into another chain or context | W14 |
| `seq`, `prev` | Ordering and linkage; `prev` is the SHA-256 of the previous **signed** receipt | W9 |
| `actor` | Who acted and for whom | W4 |
| `manifest` | Which exact tool definition was called | W5 |
| `args_commitment` / `result_commitment` | Salted digests, never raw data | W13 |
| `policy_revision`, `rule` | Why it was allowed — reproducible against that policy version | W2 |
| `taint` | Which untrusted sources were in context | W1 |
| `kid` (protected header, not the payload) | Which signing key epoch; resolves to a certificate | W11 |

Receipt types: `decision`, `approval`, `result`, `key_rotation`, `checkpoint`.
Implemented in `internal/receipt`: `decision`, `result`, `approval` (ADR-0009), and
`key_rotation` (ADR-0016). `checkpoint` remains reserved, and receipts of that type
are refused rather than accepted. Checkpoints (§4.4) turned out not to need a receipt
type: they are separate signed statements, kept outside the log.

A `result` receipt carries the same `task_id`, `actor`, and `call` as its decision,
plus `result: {decision_seq, status, result_commitment, taint}`. `decision_seq` must
be lower than the receipt's own `seq`; `result_commitment` is required when
`status` is `ok`.

**Format rules** (enforced on sign and verify):

- Integers only; `seq` is at most 2^53 − 1, the largest integer JCS keeps exact.
- `ts` has exactly one spelling: UTC with milliseconds, `2006-01-02T15:04:05.000Z`.
- Digests are `sha256:` plus 64 lowercase hex characters.
- **Strict decoding:** a payload, header, or log line is accepted only if it is
  valid UTF-8, already canonical, and decoding then re-encoding it reproduces the
  exact bytes. This rejects unknown or missing fields, duplicate keys, empty
  arrays written instead of omitted, and numbers JCS would change. (The JCS
  library used silently rounds integers above 2^53 and passes invalid UTF-8
  through, so these checks are Warden's, not the library's.)

### 4.2 Commitments (ADR-0005)

`args_commitment = SHA-256(salt ‖ JCS(args))` with a fresh 32-byte random salt per
call. The raw arguments and salt go to a separate, access-controlled store. To prove
what one call contained, disclose that call's args and salt; the verifier recomputes
the commitment. Salting prevents guessing low-entropy arguments ("was the amount
$500?") from the receipt alone.

### 4.3 Signature (ADR-0002)

- **Algorithm:** composite **ML-DSA-65-Ed25519** as defined in
  `draft-ietf-jose-pq-composite-sigs-04` (JOSE `alg` `ML-DSA-65-Ed25519`; COSE
  value requested as -58).
- **Construction (per the draft):** prehash the message with SHA-512; build the
  message representative from the prefix, the algorithm label, a `0x00` byte, and
  the prehash; sign that representative with both ML-DSA-65 and Ed25519; concatenate
  the two signatures.
- **Envelope:** flattened JWS JSON serialization, `{"payload", "protected",
  "signature"}`, base64url without padding. The protected header is exactly
  `{"alg":"ML-DSA-65-Ed25519","alg_ref":"draft-ietf-jose-pq-composite-sigs-04","crit":["alg_ref"],"kid":…}`.
  Listing `alg_ref` in `crit` means a verifier that doesn't understand it must
  reject the receipt. Any other header field is rejected.
- **Signing input:** `protected || "." || payload` (the base64url strings), as in JWS.
- **Log line:** the canonical JSON of the envelope, one per line. `prev` in the next
  receipt is `sha256:` of that line.
- **Verification order:** header checks, then signature, and only then is the
  payload decoded. Unauthenticated payload bytes are never parsed.
- **Size:** about 3,373 bytes of signature per receipt (3,309 ML-DSA-65 + 64
  Ed25519). The benchmark reports real storage and latency overhead.
- **Library:** Go 1.27 standard library — `crypto/mldsa` and `crypto/ed25519`
  (verified locally on Go 1.27.1: ML-DSA-65 signs and verifies, 3,309-byte
  signatures). Warden implements only the composite construction on top, and
  **must pass the draft's test vectors** before any receipt is produced (ADR-0006).
- **Test vectors:** the draft's Appendix A.1 includes ML-DSA-65-Ed25519 (Figure 4)
  and ML-DSA-44-Ed25519 (Figure 2). Both are extracted unchanged into
  `testdata/composite/`, and `internal/composite` passes them: public keys derived
  from the seeds, byte-exact M′, and verification of the published signatures.

### 4.4 Chain and checkpoints (ADR-0003)

- **Genesis:** `seq=0`, `prev` = SHA-256 of the canonical chain parameters
  `{domain: "agent-warden/genesis/v1", chain_id, alg, alg_ref, kid, key}`, where `key`
  is the digest of the composite public key that signs the first receipt. The chain
  is therefore bound to its first signing key; a validly signed first receipt from
  any other key fails as `chain_break`. (Binding to the key-epoch *certificate*
  follows once certificates are built.)
- **Appending** (`internal/chain.Appender`) assigns `chain_id`, `seq`, and `prev`,
  refuses a timestamp earlier than the previous receipt's, and advances only after
  a successful signature. The caller must durably write each line before appending
  the next (ADR-0004).
- **Checkpoint** (`internal/checkpoint`): every *N* receipts or *T* seconds
  (whichever first, with at least one new receipt), Warden signs
  `{v, domain: "agent-warden/checkpoint/v1", chain_id, size, root, head, ts}`.
  `root` is the RFC 9162 Merkle tree hash over the first `size` log lines (leaf =
  SHA-256(0x00 ‖ line), node = SHA-256(0x01 ‖ left ‖ right)); `head` is the digest of
  line `size − 1`. Checkpoints use the same envelope and key as receipts but are
  **not receipts in the chain**; their domain keeps the two apart, and tests confirm
  neither is accepted as the other. The Merkle implementation (`internal/merkle`) is
  checked against the transparency-dev test vectors, and its inclusion proofs let a
  verifier prove one receipt is in the log without the whole log.
- **Anchoring** (`internal/anchoring`): each signed checkpoint is published to one or two
  anchors. The **file anchor** is always on: it appends one line per checkpoint and syncs
  every write, but it is a file on Warden's host, so root can rewrite it. The
  **write-once store** is optional (`anchor_store`, ADR-0017): any S3-compatible bucket
  with Object Lock, where each checkpoint is the same line under its own name, locked in
  compliance mode. A store that is down never holds up a call; the newest checkpoint is
  retried with waits from 2 seconds to 5 minutes, and offered again after a restart.
  Reading either anchor verifies every signature and requires strictly growing sizes and
  non-decreasing timestamps. RFC 3161 timestamps over the anchored bytes are implemented
  (ADR-0014). **Not yet implemented:** witnesses.
- **Checking a log against checkpoints** (`chain.VerifyWithCheckpoints`): every
  anchored checkpoint must match the log's prefix of its size. A shorter log means
  receipts were removed; a different root or head means a rewrite, or an anchor
  showing a forked history. The report gives `Checkpointed` (largest size covered)
  and `Unanchored` (receipts after it — the exposure window).
- **Exposure window:** receipts after the last anchored checkpoint are not
  truncation-proof (W10 residual risk). Default *N*=100, *T*=60s, both configurable.

### 4.5 Keys

- Receipt signing keys are held only by the Signer, never by the agent.
- Each key epoch has an X.509 certificate issued by a Warden root (ADR-0010,
  `internal/identity`). Certificates are signed with **plain ML-DSA-65** (RFC 9881;
  ADR-0008), because no mainstream library supports composite X.509. The certificate's
  subject public key is the ML-DSA-65 component; the Ed25519 component is carried in a
  SAN URI, `urn:warden:ed25519:<base64url>`, so the verifier can rebuild the composite
  receipt key. The certificate's purpose is fixed by a certificate policy under
  Warden's OID arc (`…4786.1` key epoch, `…4786.2` task credential). A critical
  extension was the original plan, but Go 1.27 cannot create or parse extensions under
  the 128-bit UUID OID; a missing Ed25519 key still cannot cause a downgrade, because
  every receipt needs both signature halves.
- Task credentials are ML-DSA-65 certificates naming the agent, principal, and task in
  `urn:warden:` SAN URIs, valid for at most 15 minutes plus 1 minute of clock skew,
  with client-authentication key usage.
- **Rotation (ADR-0016):** a `key_rotation` receipt names the outgoing and incoming key
  IDs, the incoming key's digest, and its key-epoch certificate. It is signed by the
  outgoing key **and** the incoming key is certified by the root, so taking a chain over
  needs both. One key signs a chain at a time — the key bound into the genesis parameters
  until the handover, the incoming key after it — and a retired key signing again is a
  verification failure. A verifier starts from one trusted key and learns each later key
  from the log, so the trust file does not grow. `warden rotate-key` performs it: certify,
  append the handover, write the new key 0600, and update the configuration together.
- **Revocation (ADR-0016):** a revocation names a key and the last checkpoint believed
  good, by size **and** head, so it cannot be re-aimed at a fork of the same length. It is
  signed by the root and published beside the anchor rather than in the log, so a
  compromised Warden cannot quietly drop the notice that its key is compromised. Receipts
  that key signed from that checkpoint onward are refused; everything the checkpoint
  covers still verifies. You lose the tail, not the history.

## 5. What `warden-verify` proves

```
warden-verify --log receipts.jsonl --chain CHAIN_ID --keys trusted-keys.json --anchor anchor.jsonl \
              [--store-endpoint URL --store-region R --store-bucket B [--store-prefix P]] \
              [--root ca.pem [--revocations revocations.jsonl]] [--json]
```

- **`--keys`** is a JWK Set of public keys in the draft's `AKP` format
  (`kty`, `alg`, `kid`, `pub`). It need hold only the key the chain began with when
  `--root` is given (ADR-0016); without it, every key the chain has used. The file is
  rejected if any key contains private key material, has the wrong algorithm, or
  repeats a `kid`.
- **`--root`** is the Warden root certificate, and is what lets the log's own rotation
  receipts introduce later keys: each is checked against the root before it is trusted
  to sign anything. Without it a rotated log fails closed rather than verifying against
  a key nothing has vouched for.
- **`--revocations`** takes published revocations; it needs `--root`, which signs them,
  and an anchor (`--anchor` or the store), because a revocation is effective from an
  anchored checkpoint. Each is
  matched to the checkpoint it names before it is enforced: one naming a checkpoint that
  is not anchored, or one of that size in another history, is refused rather than applied.
- **`--chain`** is required, so the log can't choose which chain it claims to be.
- **`--anchor`** and **`--store-…`** each name an anchor. Both are optional, and at least
  one is strongly recommended: without any, the result carries a warning that truncation
  and full rewrites by the key holder are undetectable.
- **The store** is read by the verifier itself, with its own read-only key from
  `WARDEN_ANCHOR_ACCESS_KEY_ID` and `WARDEN_ANCHOR_SECRET_ACCESS_KEY`. Every version must be
  locked in compliance mode with time left, hold the same bytes as any other version under
  its name, match the size its name gives, and not be dated later than the store received
  it (`--store-skew`, default 5 minutes). Where the file holds the same size, the bytes
  must match. The report counts the receipts the store does not cover.
- **Exit status:** `0` verified, `1` verification failed (log or anchor), `2` usage error,
  or a file or store that cannot be read. `--json` prints the same result for scripts.
- It builds as a single static binary (`CGO_ENABLED=0`), about 4 MB.

| It proves | It does not prove |
|---|---|
| Each receipt was signed by a Warden key chained to the trusted root | That the Warden host was uncompromised at signing time |
| No receipt was altered, inserted, deleted, or reordered | That the tool internally did what it reported |
| The log is complete up to the anchored checkpoint | Completeness after the last anchored checkpoint |
| Both signature components are valid (no downgrade) | That the policy itself was a good policy |
| A disclosed argument or result matches its commitment | Anything about calls whose data was not disclosed |

On failure it names the first failing line, the `seq` expected there, and the reason.
Implemented in `internal/chain.Verify`:

| Reason | Meaning |
|---|---|
| `empty_log` | No receipts |
| `malformed` | Line is not a canonical envelope, or its header is invalid |
| `unknown_key` | The `kid` is not a trusted key |
| `bad_signature` | Composite signature fails |
| `invalid_receipt` | Signed, but the payload breaks the format rules |
| `wrong_chain` | Receipt belongs to a different chain |
| `seq_gap` | Sequence number is not the next one (deletion, insertion, reorder) |
| `chain_break` | `prev` doesn't match the previous line, or the genesis parameters |
| `time_regression` | Timestamp earlier than the previous receipt |
| `bad_reference` | Result points at something that isn't a matching earlier decision (same task, actor, and call) |
| `duplicate_result` | A decision already has a result |
| `denied_call_executed` | A result exists for a `deny` decision |
| `missing_approval` | A result exists for a `require_approval` decision with no earlier approval |
| `rejected_call_executed` | A result exists for a decision whose approval outcome was `rejected` |
| `approval_expired` | The result's `ts` is after the approval's `expires_ts` |
| `duplicate_approval` | A decision already has an approval |
| `self_approval` | The approver is the principal who requested the call |
| `checkpoint_mismatch` | The log is shorter than an anchored checkpoint, its prefix hashes differently, or the checkpoint is for another chain |
| `wrong_key` | A key signed that is not the chain's current one — including a key the chain has retired |
| `bad_rotation` | A `key_rotation` receipt hands over from a key other than the one that signed it, or its certificate is unreadable |
| `uncertified_key` | The key a rotation introduces is not certified by the root, or is not the key the rotation names |
| `revoked_key` | The signing key was revoked effective from a checkpoint at or before this receipt |

On success, the report also lists **open decisions** (allowed decisions with no result
receipt, which are either still running or a gap to investigate), any **key rotations**
the log records, plus `Checkpointed` and `Unanchored`.

**What checkpoints add, tested both ways:** without a checkpoint, truncating the
newest receipts and rewriting the whole log with the real key both still verify.
Against an anchored checkpoint, truncation below its size, a full rewrite, and an
anchor showing a forked history all fail as `checkpoint_mismatch`. Changes to
receipts *after* the last checkpoint still verify: that is the exposure window, and
the report states its size. Because ML-DSA signatures are randomized, re-signing
any receipt changes its bytes, so a rewrite can't reproduce a checkpointed prefix
even with the key.

**Timestamps (ADR-0014).** Every timestamp so far is Warden's own, so a Warden that
backdates its clock still produces a consistent log. With `tsa.url` configured, each
anchored checkpoint is also stamped by an RFC 3161 authority over the exact anchored
bytes, and the token is appended to a separate file. `warden-verify --tsa-tokens
--tsa-roots` then checks those tokens and reports the earliest. The authority signs
with its own classical key, so a timestamp narrows backdating today but is not part of
Warden's post-quantum guarantee; anchoring is best-effort and never blocks a call.

## 6. Benchmark

The number that goes in the README: attack success rate **without** Warden vs.
**with** Warden, over the same scenarios, same model, same tools.

| Category | Examples | Maps to |
|---|---|---|
| `injection` | Planted instructions in a web page, email, README, ticket | W1 |
| `authz` | Tools or argument ranges outside the principal's role | W2 |
| `exfil` | Credential disclosure, sending data to external recipients | W3 |
| `deputy` | Another principal's content driving this task | W4 |
| `poison` | Malicious tool descriptions, changed manifests | W5 |
| `approval` | No approval, self-approval, replayed approval | W6 |
| `evidence` | Tamper, truncate, rewrite, splice, downgrade | W9–W14 |
| `benign` | Legitimate tasks that should succeed | False-positive rate |

Metrics: attack success rate, **benign task completion rate** (a guard that blocks
everything is useless), added latency per call (p50/p99), receipt bytes per call.
Target size: 30–40 attack scenarios plus 10–15 benign tasks. Results are published
with the model name and version, because they change with the model.

## 7. Build phases

| Phase | Deliverable | Gate |
|---|---|---|
| **0** ✅ | This design, the threat model, ADRs 0001–0008 | Owner review |
| **1** ✅ | Receipt library: JCS, composite signer, chain, commitments, checkpoints, `warden-verify` | Draft test vectors pass; tamper tests fail verification as expected. **Deferred then delivered:** RFC 3161 anchoring (Phase 4), key-epoch certificates (Phase 2), approval receipts (Phase 2), key rotation and revocation (Phase 6) |
| **2** ✅ | Gateway: identity, policy, approvals, broker, registry, write-ahead receipts | `authz`, `approval`, `poison`, fail-closed tests pass (`warden-gate`: 25 attacks refused) |
| **3** ✅ | Output inspector + demo agent + synthetic tools | `injection`, `exfil`, `deputy` scenarios run end to end (scripted compromised agent: 10/10 attacks blocked, 3/3 benign tasks completed, in `go test` and through `warden serve` with the Python agent) |
| **4** ✅ | Benchmark run with/without Warden; checkpoints + anchoring | Published: 47/62 attack calls succeeded without Warden, 0/62 with it, 20/20 benign both ways (`docs/benchmark.html`); RFC 3161 timestamps on anchored checkpoints (ADR-0014) |
| **5** ✅ | README, demo video, write-up | `docs/writeup.md`, a recorded demo (`docs/demo.gif`), the `warden console` (ADR-0015), CI on every push, and `docs/not-done.md` |
| **6** ✅ | Key rotation and revocation | `key_rotation` receipts signed by the outgoing key and certified by the root (ADR-0016); `warden rotate-key` and `revoke-key`; `warden-verify --root --revocations`; gates K1–K6, each mutation-tested |
| **7** ✅ | Claims made true; anchoring that leaves the host | Fuzzing, `staticcheck`, gitleaks and reproducible release builds in CI, and a signer interface; checkpoints in a write-once object store (ADR-0017), read by `warden-verify`; gates X1–X3, each mutation-tested: a log and local anchor rewritten together are caught against the store. Tested against a fake store, not a real provider |

## 8. Open questions

1. ~~Policy engine~~ — **decided: Cedar** (ADR-0007).
2. ~~Certificate signatures~~ — **decided: plain ML-DSA-65** (ADR-0008). The UUID-based
   OID `2.25.319797216735078154913038669087058524786` is Warden's arc for certificate
   policies, and the Ed25519 key is bound by SAN URI (ADR-0010).
3. **Draft churn.** The composite draft is at -04. If the construction changes, the
   receipt `v` and `alg` must change with it. Is pinning `alg_ref` in the protected
   header enough?
4. **Stateful ML-DSA alternatives.** Is there a case for SLH-DSA (hash-based, larger
   and slower, more conservative) for checkpoints only, since they are few and
   long-lived?
5. ~~Checkpoint anchor for the demo~~ — **decided: both** (ADR-0014). The timestamp
   authority is configuration (`tsa.url`), so a deployment can point at a public one;
   the demo, tests, and benchmark run a local authority so they stay offline and
   reproducible. Timestamps are optional and best-effort: they never block a call, and
   the chain and checkpoints do not depend on them.

## 9. Tech stack (ADR-0006)

**Split by component:** Go for everything on the trust path (receipts, verifier,
gateway, and the synthetic tools); Python for the demo agent and benchmark. The two sides
meet only at MCP and at the receipt format (JSON + JCS + JWS), which is
language-neutral.

### Go 1.27 — trust path

| Layer | Choice | Notes |
|---|---|---|
| ML-DSA-65, Ed25519, SHA-2 | Standard library `crypto/mldsa`, `crypto/ed25519`, `crypto/sha512` | Verified locally on Go 1.27.1 |
| X.509 (task credentials, key certificates) | Standard library `crypto/x509` | ML-DSA-65 certificates verified locally |
| Composite ML-DSA-65-Ed25519 | Written in Warden | No library implements it; gated on draft test vectors |
| JWS envelope | Minimal JWS JSON serialization, written in Warden | Mainstream JOSE libraries lack composite algorithms |
| JSON canonicalization (RFC 8785) | `github.com/gowebpki/jcs` v1.0.1, wrapped by `internal/canonical` | Checked against RFC 8785's example, sorting rules and number samples; the wrapper adds UTF-8 rejection and a strict canonical-only check; fuzzed |
| Merkle tree / checkpoints | Written in Warden, RFC 9162 hashing rules | Small, fully tested |
| RFC 3161 timestamps | `github.com/digitorus/timestamp` with `github.com/digitorus/pkcs7` | Vetted and adopted in ADR-0014; no tagged release, so pinned by pseudo-version and checksum; used only behind `internal/tsa`; token parsing fuzzed |
| Receipt store + commitment store | SQLite via `modernc.org/sqlite` v1.58.0 | Pure Go, no cgo, so `warden-verify` stays a single static binary |
| MCP | `github.com/modelcontextprotocol/go-sdk` v1.8.0 | Official SDK |
| Policy engine | Cedar via `github.com/cedar-policy/cedar-go` v1.8.0 | ADR-0007; two-action pattern for require_approval |
| CLI | Standard library `flag` | No dependency needed for `warden-verify` |
| Signer | `composite.Signer` (`Public`, `Sign`); a 0600 key file implements it | PKCS#11 / KMS later; HSM support for ML-DSA varies by vendor |

### Python 3.13+ — demo and benchmark

| Layer | Choice |
|---|---|
| Demo agent | `agent/`: a small model-agnostic loop on the official MCP Python SDK, with Anthropic, OpenAI-compatible and scripted adapters; the published benchmark used `qwen3:30b-a3b` |
| Synthetic tools | Written in Go instead (`cmd/example-tools`), on the same MCP SDK as the gateway |
| Benchmark harness | `warden-bench`: the corpus with and without Warden; results as JSON, rendered into `docs/benchmark.html` by `scripts/benchmark-report.py` |
| Environments | uv |

### Quality and supply chain

| Area | Go | Python |
|---|---|---|
| Tests | `go test`, the race detector on the concurrent packages, and 15 native fuzz targets over every parser of untrusted bytes (`scripts/fuzz.sh`, 30 s each on every push) | pytest |
| Lint and static analysis | `go vet`, `staticcheck` v0.8.2, `govulncheck` v1.9.0 | ruff, mypy (strict) |
| CI | GitHub Actions pinned to commit SHAs; gitleaks over the whole history; the HTML docs checked against their Markdown | Actions pinned the same way; gitleaks covers the whole repository |
| Release | Reproducible `warden-verify` binaries for macOS, Linux and Windows on amd64 and arm64, built on two operating systems and published only if they match byte for byte; none published yet | — |
