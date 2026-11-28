# 0033. Opt-in cross-origin link reachability checks

## Status

Proposed

## Context

NetzZwergenWacht crawls and audits a single origin by design (ADR 0006): every
collector is scoped to the target origin, and third-party origins are observed
only as dependencies of that origin, never contacted directly. Internal broken
links are therefore detected with full evidence, while external links are parsed
but never verified — a dead outbound link is indistinguishable from a live one
in the evidence model.

Comparable tools (squirrelscan, via a shared dead-link cache) verify external
links. Unbounded third-party requests would break the origin-scope invariant,
leak the audit activity to unrelated hosts, and multiply request volume; a hard
default-off switch keeps the deterministic core's network surface unchanged.

## Decision

External link reachability is an explicit, operator-authorised extension of the
origin scope, never a default:

- A `[policy]` flag (for example `external_link_checks = true`, mirroring the
  deliberate `allow_private` pattern) enables it. Without the flag, no
  third-party request is ever made.
- Verification uses HEAD (falling back to a bounded GET) only. No cookies are
  sent, no response bodies beyond a status classification are retained, and
  third-party links are never recursed into.
- A dedicated, small `ExecutionBudget` bounds concurrency, timeout, and the
  number of checked links per audit; cancellation applies as elsewhere.
- Each result is classified as third-party reachability evidence, distinct from
  origin evidence: status classes (`success`, `redirect`, `client_error`,
  `server_error`, `timeout`, `blocked`) rather than findings about the target.
  A broken external link may inform a finding, but the third-party response
  itself is never attributed to the target's quality.

## Consequences

Operators gain SquirrelScan-style dead-link detection without weakening the
default origin boundary. Third-party hosts observe the auditor's requests, which
is documented in the operator guidance. Scope decisions that later require
authenticated or stateful third-party checks need a separate decision; this ADR
covers link reachability only.
