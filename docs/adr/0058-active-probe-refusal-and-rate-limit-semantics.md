# 0058. Active probe refusal, noise and rate-limit semantics

## Status

Superseded by 0051

ADR 0058 was folded into ADR 0051 during implementation of the probe refusal and throttling hardening (`feature/probe-hardening`). ADR 0051 is the authoritative text. Two details settled during implementation: auth redirects are recognised from `Location` without following them, and `200` refusal pages use declared `body_markers` strings rather than a token-overlap similarity score.

## Context

ADR 0051 (`Proposed`, developed on branch `feature/active-probe`) introduces `nzw probe` with five control checks per resource pass, outcomes `Violated`/`Enforced`/`Inconclusive`, second-pass confirmation for `Violated`, and the privacy rule that a `ProbeExchange` stores status, body size and `MarkerObservation` (`Present`/`Absent`/`Unknown`) but never the response body or the marker value. Its first slice defines a refusal as HTTP `401`, `403` or `404` without the marker and places redirects and other `200` responses into `Inconclusive`.

That initial rule is deliberately conservative, but real applications frequently express access refusal in ways that satisfy none of those three status codes while still denying access:

- redirecting an unauthorised reader to a login endpoint (`302` to `/login` or `/auth/sign-in`, possibly rendering the login form with status `200` after same-origin hops);
- rendering a login form or explicit permission-denied notice with status `200`.

Conversely, comparing raw response bodies or naive markers breaks on dynamic noise (CSRF hidden inputs, per-request nonces, timestamps) and can misread WAF or rate-limit answers. Treating `429` (or `Retry-After` backoff exhaustion / bot-challenge pages) as a refusal would report `Enforced` because the scanner got rate-limited — exactly the measurement-infrastructure failure that NZW's `Measurement` honesty rules forbid.

Both ADR 0051 and this ADR are `Proposed`. Before ADR 0051 moves to `Accepted`, its control table and outcome paragraph must be reconciled with the rules below into one consistent text rather than keeping two conflicting rule statements.

## Decision

1. **Explicit refusal contract in the probe file, plus narrow defaults.** A probe file may declare `auth_path_prefixes` (same-origin path prefixes such as `["/login", "/auth/"]`) and `refusal_body_markers` (strings that unambiguously denote a refusal page and never contain the owner's secret marker). An unauthenticated negative control run in the probe file is also allowed to learn whether those responses denote refusal without marker presence.
2. **Refusal recognition widened only with proof.** For an identity read (the "other identity" or "anonymous visitor" rows of the ADR 0051 control table), a response counts as a refusal when it contains no owner marker, was not truncated (`MarkerObservation` is not `Unknown`) and satisfies one of:
   - status `401`, `403` or `404` (existing rule);
   - a redirect chain whose hops all stay on the scope origin, end on a path matching `auth_path_prefixes`, and end without the owner marker in a complete body;
   - status `200` containing a declared `refusal_body_markers` string (and passing the existing negative checks that this marker is not ubiquitous, verified against control responses where applicable).
   A generic `200` without the owner marker and without a declared refusal marker remains `Inconclusive`, never `Enforced`. Redirects to another origin or to non-auth paths remain `Inconclusive`, and credentials are never forwarded to another origin (unchanged from ADR 0051).
3. **Rate limits and bot challenges abort the pass as `Inconclusive`.** If any request in a pass receives `429`, `503` with a WAF/challenge classification (reusing the refusal classification approach in `src/collection/crawl_cache.rs`) or an explicit rate-limit header state (`x-ratelimit-remaining: 0` with refusal status), the engine does not evaluate cross-identity conclusions for that pass. The probe run stops further requests for that resource (and backs off other resources under `Retry-After` within the mission deadline) and returns `Inconclusive` with a new typed `InconclusiveReason` variant (`RateLimited` or `ChallengeObserved`, plus retry-after hint when present). A rate-limited pass is never counted as `Enforced` or `Violated`, and `Violated` still requires two complete, non-rate-limited passes.
4. **Noise-tolerant marker and content evaluation without storing bodies.** Comparison of control and test responses runs transiently in memory over the already bounded response bytes before bodies are dropped. For marker presence, `MarkerObservation` remains the single source of truth. To avoid CSRF/timestamp differences confusing content checks (where content similarity is consulted, for example recognising a rendered login page or owner-content overlap), comparison uses a normalised representation that strips hidden input values, known CSRF meta tokens and HTML comments, and computes a bounded token-overlap ratio; only small numeric results (`normalised_token_overlap_milli: Option<u16>` or refusal-match flags) are added to `ProbeExchange`, never the normalised text, hidden values or marker strings.
5. **Controls and negative controls remain non-negotiable.** All five ADR 0051 control rows must still yield usable observations for `Enforced` (including owner success with marker and other-identity own-resource success with its own marker). Widening what counts as "refused" never relaxes control validation or the identical-credential refusal rule.

## First slice

- Pure evaluator unit tests over constructed `ProbeExchange` sequences cover: `302` to `/login` then `200` login page with auth prefix declared → `Enforced` when controls pass and both passes agree; same redirect with truncated body or marker `Unknown` → `Inconclusive`; cross-origin redirect or non-auth redirect → `Inconclusive`; generic `200` without marker and no refusal marker → `Inconclusive`; any `429` in a pass → `Inconclusive(RateLimited)` and no remaining requests for that resource.
- Local HTTP fixture integration test (without Chromium) exercises a login-redirect fixture, a CSRF-per-request page and a `429`-after-N-requests fixture, proving neither rate-limit nor token noise is reported as access-control enforcement or violation.

## Consequences

- Probes report `Enforced` on real applications that refuse via login redirects or denial pages instead of leaving operators with mostly `Inconclusive` outcomes, while rate limits stop producing false confidence in either direction.
- Probe files gain two optional fields; existing probe files parse unchanged, and an undeclared login redirect outside the narrow configured prefixes still gives `Inconclusive` (honest limitation, documented in report notes).
- `InconclusiveReason` gains variants, so exhaustive matches on that enum (reports, exit-code mapping if pattern-matched, tests) must handle `RateLimited` and `ChallengeObserved` explicitly; `Unverified` older consumers will reject the new serialised variant, which is acceptable while the format is pre-`1.0` and noted in release notes.

## Status history

- Reconciliation completed (commit e48a9ef): refusal and throttling rules were folded into ADR 0051 and this ADR is `Superseded by 0051`. Body lines saying both ADRs are `Proposed` describe drafting state only (`0051` is the sole authoritative probe ADR and remains `Proposed` on its own decision trail). Refusal-marker non-distinctiveness on positive controls is enforced in `src/probe/evaluate.rs` via `InconclusiveReason::MarkerNotDistinctive`.
