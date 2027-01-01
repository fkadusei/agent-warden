# ADR-0019: Connecting again to a tool server that stops

- **Status:** Accepted
- **Date:** 2026-12-31
- **Related:** threat W5 (tool poisoning); ADR-0011 (tool server connections),
  ADR-0018 (GitHub's server); Phase 8 plan, step 8.5

## Context

Warden connected to each tool server once, when it started. If a locally run server
stopped, or an HTTP server that keeps sessions restarted, every later call to it was
refused until Warden was restarted. Restarting Warden drops held calls, so a crash in one
tool server lost approvals people were still considering.

A restart is also the moment a tool can change: a program updated on disk comes back with
new definitions.

## Decision

1. **A lost connection is opened again when it is next needed,** when Warden lists the
   server's tools before a call. Nothing runs in the background. A local server is
   started with the same command and credentials as before.
2. **A tool call is never repeated.** If the connection is lost during one, the tool may
   already have acted. The agent gets an error and the receipt records it, as before.
   Only listing tools, which changes nothing, is tried again.
3. **The new connection gets no trust from the old one.** The listing that opened it is
   checked against the pins like any other, so a changed tool is denied with
   `tool_changed` while the server's other tools keep working.
4. **Attempts are spaced out.** The wait after an attempt starts at one second and doubles
   to one minute. It starts over once a connection has lasted a minute. Until then calls
   are refused, so an agent whose calls crash a server cannot make Warden start it in a
   loop.
5. **The operator is told,** on Warden's own output: each reconnection or failed attempt,
   and each exposed tool that came back changed or missing.

## Consequences

- Held calls survive a tool server's crash.
- Warden starts whatever program is at the configured path, and gives it the credential.
  This was already so at Warden's own start; now it can happen at any time. Pins cover
  tool definitions, not programs, so that path must be writable only by the operator.
- A call that fails because its server died is reported as a tool server error. Whether
  the tool acted is unknown, and a person has to look.
- A server that hangs without exiting is not restarted.
- Using a changed tool still needs a review, a new pin and a Warden restart.

## Alternatives considered

- **Watch servers and restart them in the background:** keeps programs holding
  credentials running when nobody calls them, for a slightly faster first call.
- **Repeat the interrupted call:** could post a comment or pay a refund twice.
- **Pin a digest of the program:** only works for a single file, not for `npx` or a
  container, and would suggest more protection than it gives.
