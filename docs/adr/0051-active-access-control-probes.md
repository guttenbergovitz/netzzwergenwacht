# 0051. Active access control probes

## Status

Accepted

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
4. **Secrets are named, not written.** An identity names the environment variable that holds its header value. The value is a redacted type, never appears in evidence, reports, events or errors, and is sent only to the origin in scope. Redirects are never followed; `Location` is read transiently in memory only to classify the answer (rule 7) and is never stored. `value_env` must start with `NZW_PROBE_` so a probe file cannot exfiltrate unrelated process secrets, and a plain `http` origin (even with `--allow-private`) must resolve only to loopback or private addresses, never a public address.
5. **The operator declares the intent.** A probe states that a resource belongs to one identity and gives a marker, a text that only this resource contains. The engine does not guess what is meant to be private. The operator may also declare how this application expresses refusal with an optional `[refusal]` table:
   - `auth_path_prefixes`: non-root path prefixes (starting with `/`, no query or fragment, no percent-encoded separators) such as `["/login", "/auth/sign-in"]` that denote the sign-in endpoint on the same origin;
   - `body_markers`: non-blank strings such as `["Permission denied by policy"]` that unambiguously denote a refusal page and do not overlap (contain or are contained in) any resource marker of any probe.

   Unknown fields remain rejected, and parser or validation errors never repeat a value from the file.
6. **Controls come before a conclusion.** One pass sends these requests, stopping immediately if an answer is rate-limited or a WAF/browser challenge (see rule 7):

   | Request | Expected | Otherwise |
   |---|---|---|
   | The owner reads the resource | Success with the marker and no refusal body marker | Inconclusive: the resource or session is not usable, or the refusal body marker is not distinctive |
   | The other identity reads its own resource | Success with its own marker and no refusal body marker | Inconclusive: a dead session would look like a refusal, or the refusal body marker is not distinctive |
   | The other identity reads a missing resource | No marker of the owner | Inconclusive: the marker does not identify the resource |
   | The other identity reads the resource | Refused | Success with the marker is a violation |
   | A visitor without identity reads the resource | Refused | Success with the marker is a violation |

7. **Three outcomes and explicit refusal rules.** `Violated` needs valid controls and the same result in a second pass. An attempt counts as a **refusal** only when `owner_marker` is `Absent` (the whole body was read and contains no owner marker) and one of:
   - HTTP status is `401`, `403` or `404`;
   - HTTP status is a redirect (`300..=399`) whose `Location` resolves against the probe origin to **the same scheme, host and port** and a path equal to or below (on a `/` boundary) one of `refusal.auth_path_prefixes` — recorded only as the boolean `redirect_is_auth: true`; or
   - HTTP status is `200` and at least one declared `refusal.body_markers` string was found — recorded only as `refusal_marker: present`.

   `Enforced` needs valid controls and every attempt refused. A generic `200` without a declared refusal marker, a non-auth redirect, a cross-origin redirect (even one whose path matches a sign-in prefix), an `Unknown` marker state from truncation, or a truncated body is `Inconclusive`, never a pass.

   **Throttling and challenges never count as refusals.** A response is rate-limited when status is `429`, `503` with `Retry-After`, or `403`/`429` with `X-RateLimit-Remaining: 0`; it is a challenge when `CF-Mitigated: challenge` is present or `classify_http_refusal` identifies a WAF challenge. When any answer in a pass carries either signal (`throttle: rate_limited` or `throttle: challenged`), the pass aborts without sending further controls or attempts, `evaluate` returns `Inconclusive` with the `InconclusiveReason` variants `RateLimited` or `ChallengeObserved` (checked before control outcomes), and no second pass runs. Before any subsequent request in the run, the runner waits with `tokio` for a short backoff (`Retry-After` seconds capped at 30, defaulting to 5 seconds for rate limiting without `Retry-After`, never past the run deadline).
8. **Probe evidence is its own type.** `EvidenceSnapshot` does not change. An exchange keeps the step, actor, path without query, status, body size, marker observations, `redirect_is_auth`, `refusal_marker` and `throttle`. It does not keep the body, any marker string, `Location` or any credential. `EvidenceSource` gains `ProbeExchange`.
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

# Optional refusal contract for applications that do not use 401/403/404 on denied reads.
[refusal]
auth_path_prefixes = ["/login"]
body_markers = ["You do not have permission to view this page"]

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

## Folded-in refusal and throttling rules (supersedes ADR 0058)

ADR 0058 proposed widening refusal recognition and adding rate-limit aborts. Its rules were folded into rules 5–7 above and implemented in `src/probe/evaluate.rs`, `src/probe/plan.rs` and `src/probe.rs`; ADR 0058 is marked `Superseded by 0051` so one text is authoritative.

Two choices differ deliberately from the draft in ADR 0058:
- **No redirect following for same-origin auth redirects either.** A `Location` pointing to an `auth_path_prefixes` target on the same origin already counts as a refusal signal, so following redirects would add cross-origin and redirect-loop surface without strengthening the proof. The test for same-origin redirects also proves in a fixture counter that `/login` receives zero requests.
- **No token-overlap similarity heuristic for `200` pages.** Refusal pages with status `200` are recognised through operator-declared `refusal.body_markers` strings (`MarkerObservation`) rather than fuzzy content-similarity ratios. This avoids treating a noisy or dynamically rendered page without the marker as a refusal, and requires no normalised body tokens or overlap scores in `ProbeExchange`.

Rate-limit and challenge classification deliberately excludes generic `BotBlocked` labels on `403` (`server: cloudflare` or body text "access denied"), because those strings can be a real application refusal rather than an intermediary challenge.

## Not decided

Methods that write, import of HAR files, sign-in flows and token renewal, cookies with CSRF tokens, storing probe runs in the evidence store, and the presentation in the Workbench and the TUI. Each needs its own decision, and methods that write also need a model of consent and clean-up.

## Consequences

- The product can state that one identity read the data of another, with the controls that support the statement.
- The operator must prepare two accounts with test data. This is work that an audit of a URL does not need.
- An application that refuses with a redirect or with a success status gives `Inconclusive` until a refusal can be declared in the file.
- `Enforced` speaks about one resource and one pair of identities. It does not show that access control works elsewhere.
- A redirect to an undeclared path prefix, a cross-origin redirect or a `200` page with an undeclared refusal text still gives `Inconclusive` until the operator declares the pattern in `[refusal]`. Operators must choose `body_markers` that only a refusal page carries; a too-generic string could misclassify a page, which is why it must not overlap any resource marker and must be present in a complete body.
- `ProbeAnswer` gains `redirect_is_auth`, `refusal_marker` and `throttle` fields in JSON and `InconclusiveReason` gains `rate_limited` and `challenge_observed` variants. Since `nzw probe` has not been released yet, no released report format breaks; exhaustive Rust matches on `InconclusiveReason` must handle the new variants.
- A new `EvidenceSource` variant cannot be read by older versions of `nzw`.
- When this ADR is accepted, `security-model.md` must name `nzw probe` where it now names `--active-scan`, and `vision-and-strategy.md` must list the new operating mode.

## Status history

- Status history (2026-12-29): first slice `nzw probe` is implemented. Held at `Proposed` pending the named `docs/architecture/security-model.md` update (tracked under `netzzwergenwacht-a7v.5.5` E4) and explicit decisions on remaining `Not decided` items (non-GET methods, HAR import, sign-in flows, store/TUI presentation). Later hardening recorded in rules 4 and 6: `value_env` names must start with `NZW_PROBE_` and plain `http` is loopback/private only, and declared `refusal.body_markers` must be absent on positive controls.
- 2026-12-29 promotion to `Accepted`: rules for active `GET` probes are settled and implemented. The `Not decided` list explicitly defers non-`GET` methods (tracked in `netzzwergenwacht-yi2.11`), HAR import, sign-in flows and store/TUI presentation to separate future ADRs (`Each needs its own decision`), so they are out of scope of this ADR rather than conditions of its acceptance. `docs/architecture/security-model.md` now names `nzw probe` and ADR 0018 interaction boundaries instead of the obsolete `--active-scan` flag, and `docs/product/vision-and-strategy.md` lists the Access Control Probe operating mode, satisfying the named acceptance documentation requirement.
