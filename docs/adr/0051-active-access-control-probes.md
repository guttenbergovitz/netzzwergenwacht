# 0051. Active access control probes

## Status

Proposed

## Context

NetzZwergenWacht observes an application as one anonymous visitor. It cannot answer whether one user can read the data of another, which needs at least two identities and a comparison of what each receives.

Facts checked on 2026-12-28 in the repository:

- `docs/architecture/security-model.md` already foresees active security testing that is disabled by default, explicitly enabled and restricted to authorised targets. Phase 2 of the product plan allows authorised test sessions. A complete penetration testing platform stays outside the product.
- `EvidenceSnapshot` describes one target and has no notion of who made a request.
- `EvidenceRef` points into an `EvidenceSnapshot` through `EvidenceSource`, which has no variant for an authenticated exchange.
- The HTTP collector pins resolved addresses, validates each redirect against `TargetPolicy` and caps the response size.
- ADR 0018 governs interaction inside the browser. It does not cover direct HTTP requests made with an identity.

Two options were considered. A separate tool would keep the audit free of active requests, but would duplicate findings, reports and target validation. A separate command in `nzw` shares them and keeps the boundary visible.

## Decision

1. **A separate command.** `nzw probe <file>` is the only way to run a probe. `check`, `scan`, `investigate` and `patrol` never start one, and no MCP tool offers it.
2. **The file is the scope.** It names one origin, the allowed path prefixes, the identities and the probes. A request outside the scope is refused by code before it is sent. `TargetPolicy` applies as well, so a private address still needs `--allow-private`. The file records what the operator permits. It does not prove that the owner of the application agreed.
3. **Only `GET` at first.** A `GET` can still have side effects in a badly built application, and the documentation says so.
4. **Secrets are named, not written.** An identity names the environment variable that holds its header value. The value is a redacted type, never appears in evidence, reports, events or errors, and is sent only to the origin in scope. Redirects are recorded and not followed.
5. **The operator declares the intent.** A probe states that a resource belongs to one identity and gives a marker, a text that only this resource contains. The engine does not guess what is meant to be private.
6. **Controls come before a conclusion.** One pass sends these requests:

   | Request | Expected | Otherwise |
   |---|---|---|
   | The owner reads the resource | Success with the marker | Inconclusive: the resource or session is not usable |
   | The other identity reads its own resource | Success with its own marker | Inconclusive: a dead session would look like a refusal |
   | The other identity reads a missing resource | No marker of the owner | Inconclusive: the marker does not identify the resource |
   | The other identity reads the resource | Refused | Success with the marker is a violation |
   | A visitor without identity reads the resource | Refused | Success with the marker is a violation |

7. **Three outcomes.** `Violated` needs valid controls and the same result in a second pass. `Enforced` needs valid controls and a status of 401, 403 or 404 without the marker. Everything else is `Inconclusive` with a reason, including a redirect, a truncated body and a success without the marker. It is never reported as a pass.
8. **Probe evidence is its own type.** `EvidenceSnapshot` does not change. An exchange keeps the identity name, method, path, status, body size, truncation and whether the marker was present. It does not keep the body or the marker. `EvidenceSource` gains `ProbeExchange`.
9. **Existing results are reused.** A violation is a `Finding` of category `Security` and kind `Deterministic`, under `sec.access.cross_identity_read` or `sec.access.anonymous_read`, owned by `SicherheitsZwerg`. The outcomes map to `CheckStatus` as `Failed`, `Passed` and `Unavailable`, and to the existing exit codes for findings, success and insufficient evidence.
10. **No language model.** A model may later propose a probe file. It never widens the scope, supplies an identity or decides an outcome.

## Sketch

Names may change during implementation.

```toml
[scope]
origin = "https://staging.example.org"
path_prefixes = ["/api/invoices/"]

[identities.alice]
header = "Authorization"
value_env = "NZW_PROBE_ALICE"

[identities.bob]
header = "Authorization"
value_env = "NZW_PROBE_BOB"

[[probes]]
id = "invoice-read"
owner = "alice"
other = "bob"
resource = { path = "/api/invoices/1001", marker = "Alice Test Ltd" }
other_resource = { path = "/api/invoices/2001", marker = "Bob Test Ltd" }
missing_path = "/api/invoices/99999999"
```

A file is rejected when it has an unknown field, an undefined identity, the same identity as owner and other, an empty marker, equal markers, a marker that occurs in a requested path (an error page could echo it), or a path outside the scope.

```rust
pub enum Actor {
    Identity(IdentityName),
    Anonymous,
}

pub enum MarkerObservation {
    Present,
    Absent,
    /// The body was cut before the marker was found.
    Unknown,
}

pub struct ProbeExchange {
    pub actor: Actor,
    pub path: String,
    pub status: u16,
    pub body_bytes: usize,
    pub marker: MarkerObservation,
}

pub enum ProbeOutcome {
    Violated { readers: Vec<Actor> },
    Enforced,
    Inconclusive { reason: InconclusiveReason },
}
```

The evaluation is a pure function from the recorded exchanges to a `ProbeOutcome`, so it is tested without a network.

## First slice

One local fixture server with a deliberate defect and its corrected version. The defect must give `Violated` and the correction `Enforced`. Further tests cover an expired session of the other identity, a page that always returns 200, a truncated body and a redirect to another origin, which must receive no request.

## Decided while building the first slice

- Two identities with the same credential are refused, because a read by the other would then prove nothing.
- The answer to the control of the other identity must not contain the marker of the owner. A marker that is on every page would otherwise be reported as a violation.
- An `http` origin needs `--allow-private`, because it sends credentials unencrypted.
- A file without probes is an error and not a pass, and a parser error does not quote the file, which may hold a misplaced credential.
- The report has its own JSON shape and carries the findings and checks in an `AnalyserResult`. SARIF and `nzw diff` do not read it yet.
- Both rules belong to the theme for page and form security until there are enough of them for a theme of their own.

## Not decided

Methods that write, import of HAR files, sign-in flows and token renewal, cookies with CSRF tokens, storing probe runs in the evidence store, and the presentation in the Workbench and the TUI. Each needs its own decision, and methods that write also need a model of consent and clean-up.

## Consequences

- The product can state that one identity read the data of another, with the controls that support the statement.
- The operator must prepare two accounts with test data. This is work that an audit of a URL does not need.
- An application that refuses with a redirect or with a success status gives `Inconclusive` until a refusal can be declared in the file.
- `Enforced` speaks about one resource and one pair of identities. It does not show that access control works elsewhere.
- A new `EvidenceSource` variant cannot be read by older versions of `nzw`.
- When this ADR is accepted, `security-model.md` must name `nzw probe` where it now names `--active-scan`, and `vision-and-strategy.md` must list the new operating mode.
