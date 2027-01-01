# What is not done

Written down rather than left for a reader to discover. Everything here is a real gap,
not a rough edge: none of it is hidden by the tests or the benchmark.

## Designed, not built

**Approver key handling.** Approvers hold a key file. There is no hardware backing, no
per-approval device confirmation, and no rotation story for approver keys — receipt
signing keys rotate and can be revoked (ADR-0016); these cannot.

**Hardware-backed receipt keys.** Everything that signs receipts, checkpoints and
approval statements takes a `composite.Signer`, and tests drive a whole chain through a
signer that never exposes its key. But the only implementation is a key file at mode
0600, so custody is as good as the host's filesystem. A PKCS#11 or KMS signer has to
hold both halves of the composite key, and ML-DSA support in HSMs still varies by
vendor: SoftHSM 2.7.0, for one, signs Ed25519 but not ML-DSA.

**A witness.** The write-once store (ADR-0017) stops an operator rewriting stored
checkpoints. It does not stop one who quietly stops anchoring, and nothing detects
different histories shown to auditors who read different places. That needs an independent
party to countersign checkpoints, and there is none. A deployment that does not configure
`anchor_store` has only a local file, which root can rewrite along with the log.

**Cloud credentials beyond a static key.** The store client takes an access key from the
environment. It supports no instance roles, SSO or web identity.

**Revocations and timestamps off the host.** Only checkpoints go to the store. Revocations
and RFC 3161 tokens are still local files. Losing a token loses extra evidence; hiding a
revocation helps a key thief, so the root's holder should publish revocations separately.

**Tool servers that authenticate the connection.** Warden adds header credentials to tool
calls only, so it cannot connect to a server that wants them from the start, such as
GitHub's hosted MCP server (ADR-0018). Locally run servers work.

**A tool server that hangs.** Warden connects again to a tool server that stops (ADR-0019),
but does not notice one that keeps running without answering. Pins cover tool definitions,
not the program behind them, which Warden starts again from the same path.

## Deliberately shallow

**Output inspection.** `internal/inspect` looks for planted instructions, hidden text,
directives naming exposed tools, and encoded blobs. It is pattern matching, and a
rephrased instruction passes it — the corpus contains one on purpose
(`injection-paraphrased-refund`). Findings are labels policy can use, never the reason a
call is refused. Making detection deeper would not change what Warden guarantees.

**Argument schemas are only as good as the tool's.** Validation enforces the pinned
schema (ADR-0013). A tool whose schema is `{"type": "object"}` gets nothing from it;
schema quality is part of reviewing a tool before pinning it.

## Not exercised against the real thing

**The write-once store against a real provider.** Tests and gates use an in-process fake
that enforces versions, delete markers, retention and request signatures. The signing code
matches AWS's published examples. Nothing has run against AWS S3, MinIO or any other real
store, so this proves Warden's side and not a provider's.

**RFC 3161 against a public authority.** The demo, tests, and benchmark run a local
authority so runs stay offline and reproducible. The URL is configuration, but no public
authority has been used, so their quirks (rate limits, policy OIDs, certificate chains)
are unmet.

**Tools and secrets are synthetic.** Every tool in this repository is a stand-in, and the
"payments token" protects nothing. Warden has never sat in front of a real API.

**One machine, one model.** The published benchmark is `qwen3:30b-a3b` on a laptop over
loopback. Latency is a floor, not a production figure, and the attack numbers describe
one model's behaviour and this example policy.

## Structural limits, by design

**Warden is trusted at runtime.** It decides and signs. The threat model says so. The
mitigation is that its decisions are externally verifiable, not that it cannot be wrong —
a compromised Warden can allow what it likes, and the log will faithfully record that it
did.

**A timestamp is not post-quantum evidence.** RFC 3161 tokens are signed by the authority
with classical algorithms (ADR-0014). They narrow backdating today; against an adversary
who breaks those signatures they stop being evidence, while the receipts themselves do
not.

**Policy is the guarantee, so a permissive policy is a permissive system.** Warden stops
what its policy forbids. The gate proves this by running the corpus against a
permit-everything policy and requiring every policy-dependent attack to succeed.

## Smaller things

- Rotating a key means stopping Warden first: the running server holds the receipt key and
  the store, and `warden rotate-key` opens the same store. It refuses rather than
  corrupting anything, but it is a restart, not a hot swap.
- `warden revoke-key` needs the root's private key, which a sensible deployment keeps
  offline. That is the intended cost of revocation, not an oversight, but it does mean
  revoking is a break-glass errand rather than a command you can script.
- `warden-verify` and the console follow rotations only when given `--root`. Without it a
  rotated log fails closed — correct, but it is a flag an auditor has to know to pass.
- The console shows an exported snapshot, not a live tail; refreshing is one command.
- The console has no authentication beyond a loopback bind and a startup token, and holds
  an approver key in memory while it runs with one (ADR-0015).
- `warden-verify` links two unreleased modules (`digitorus/timestamp`, `digitorus/pkcs7`),
  pinned by checksum, used only behind `internal/tsa` and only when TSA roots are passed.
- Releases are built reproducibly and compared across two operating systems, but none has
  been published, and the binaries are not signed and carry no build provenance (no
  Sigstore signature, no SLSA attestation). The checksums are only as trustworthy as the
  page they are read from.
- Fuzzing runs 30 seconds per target on each push. Targets that verify a signature on
  every input get a few thousand executions in that time, which catches regressions but
  is too little to find much new; there is no longer nightly run.
- The scenario corpus is 41 scenarios; the design targets 30–40 attacks and 10–15 benign,
  which it meets, but breadth is not depth: each attack is one shape of one idea.
