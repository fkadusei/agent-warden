# ADR-0018: Reaching a real tool server, starting with GitHub's

- **Status:** Accepted
- **Date:** 2026-12-31
- **Related:** threats W1 (injection), W3 (credential theft), W5 (tool poisoning);
  ADR-0011 (agent endpoint), ADR-0013 (argument validation); Phase 8 plan, step 8.1

## Context

Until now every tool behind Warden was written for Warden. GitHub publishes an MCP server
in two forms: one it hosts, and a program to run locally. Checked on 2026-12-31 with
v2.4.2:

- The hosted server authenticates the connection itself. Warden adds header credentials
  to a tool call only, so it cannot connect or list tools there. Its tools can also
  change whenever GitHub deploys.
- The local program takes the token in `GITHUB_PERSONAL_ACCESS_TOKEN` and can be limited
  to named tools. Releases carry checksums and a build attestation.

Connecting Warden to it exposed three assumptions that hold for our own tools and not in
general:

1. Its schemas mark `owner` and `repo` with `x-mcp-header`, which asks the client to repeat
   those arguments as HTTP headers. Warden passed the annotation on to agents, and its
   endpoint then refused calls from clients that did not send the headers.
2. The newest MCP protocol version lets a server say how long its tool list may be cached.
   The MCP library obeys, so Warden's check before each call (W5) could be answered from
   an old list, and a changed tool would go unnoticed for as long as the server chose.
3. Results are JSON inside text. Go writes `<!--` in JSON as `\u003c!--`, so the output
   inspector missed hidden comments and some instruction phrases.

## Decision

1. **Run GitHub's server locally, at a fixed version,** checked against the release's
   checksum and attestation before use. Limit it to the tools needed, pin only those
   (`warden pin --tool`), and let policy limit the repository as well as the token.
2. **Header hints stop at Warden.** The schema shown to agents leaves `x-mcp-header` out.
   The pin and argument validation use the server's full schema, and Warden itself
   follows the hints when it calls an HTTP tool server.
3. **Warden never caches a tool list,** whatever lifetime the server states.
4. **The inspector also reads text with its JSON escapes decoded,** up to four levels, and
   the credential scrubber also looks for a credential as it is written inside JSON.
5. **Text from a tool server or an agent is shown to people with unprintable characters
   escaped,** in `pin`, `approve` and `call`, so it cannot hide or reorder what a reviewer
   reads.

## Consequences

- No change to receipts, pins or any signed format. Existing pins stay valid.
- The token sits in the tool server's environment while it runs, where another process
  of the same user can read it. Warden pins tool definitions, not the program behind them.
- If the tool server stops, calls are refused until Warden is restarted. *(Changed by
  ADR-0019: Warden connects to it again.)*
- Servers that authenticate the connection, such as GitHub's hosted one, remain
  unsupported.
- GitHub does not state who wrote an issue in the form Warden reads, so all its output
  carries one fixed taint label rather than `foreign_principal`.
- Decoding escapes can flag text that merely talks about escaped markup. Flags only add
  caution, so this errs in the right direction.
