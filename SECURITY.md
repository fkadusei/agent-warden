# Security policy

Agent Warden is a security project, so reports of ways around it are especially welcome.

## Report a vulnerability

**Please don't open a public issue.** Report it privately on GitHub: open the repository's
**Security** tab and choose **Report a vulnerability**.

Include what you can of:

- what an attacker gains, and what access they need first;
- the commit you tested, and the steps or a small test that shows the problem;
- your configuration or policy, if it matters.

Use synthetic data, and never include real keys, tokens or customer data.

One person maintains this project, so there is no guaranteed response time. You will get a
reply, an assessment, and credit in the fix if you want it. Please allow time for a fix
before publishing.

## Supported versions

There is no published release yet. Fixes go to the `main` branch only.

## What counts

Anything that breaks a promise in the [threat model](docs/threat-model.md). For example:

- a tool call that runs without passing policy, or without a required approval;
- an approval that is forged, reused, or applied to a different call;
- a tool credential that reaches the agent or a receipt;
- a call that runs without its decision receipt being written first;
- a changed, cut or forged log that `warden-verify` accepts when it should not;
- a crash or hang caused by input an attacker controls.

## What is already known

These are documented limits, not vulnerabilities:

- a planted instruction that the output inspector does not flag. Detection is not the
  guarantee; a harmful call that policy should have stopped is a vulnerability;
- a policy that permits something harmful;
- an attacker who controls the running Warden process;
- receipts cut off after the last anchored checkpoint;
- root rewriting both the log and the anchor file when no write-once store is configured.

[What is not done](docs/not-done.md) has the full list. If you can make one of these worse
than described, please report it.
