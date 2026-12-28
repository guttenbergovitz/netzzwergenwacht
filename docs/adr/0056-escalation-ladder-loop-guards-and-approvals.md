# 0056. Escalation ladder, loop guards and operator approvals

## Status

Proposed

## Context

Once a mission can request follow-up acquisition (ADR 0055), an LLM planner can repeat work instead of progressing: calling the same tool with the same arguments after an identical error, polling a URL with delays hoping for a different answer, or probing variations that keep returning the same page. Network-backed loops also risk hammering a target or triggering web application firewalls, turning measurement-infrastructure limits into misleading application findings.

Escalation to deeper instruments or wider scope needs an explicit ladder with human authority where scope or safety changes. ADR 0018 already requires explicit policy and network isolation preferences for active browser probes, and ADR 0024 forbids silent provider substitution and specifies that the operator chooses among retry, edit configuration, another model, deterministic continuation or cancel when a provider fails.

## Decision

1. **Three deterministic loop guards run in code, outside the model.** The orchestrator keeps bounded per-mission counters and evaluates them before dispatching any tool or acquisition call:
   - **Failure loop:** identical canonical `(tool_id, sha256(canonical_args))` returning the same `ErrorKind`/`DiagnosticToolError` class 3 times stops automatic retries of that call signature and forces the branch to either take a materially different tool or move to `blocked` for operator decision.
   - **Poll loop:** repeated identical read-only acquisitions interleaved with sleeps or timers (3 identical results with sleeps) stop that polling branch and require a new acquisition parameter, a new hypothesis or operator input.
   - **Stagnation on semantic outcome:** repeated acquisitions with different inputs whose **semantic outcome fingerprint** is unchanged (status class, normalised structural content or rule outcome hash with hidden inputs, timestamps, nonces and CSRF tokens removed, and error signatures) increment warning tiers at 5, 15 and 30 repetitions (multiplier 1, 3, 6 of a base threshold of 5); at the highest tier the intent ends as `exhausted` with reason `stagnant`. Raw body hashes are never used for stagnation because timestamps and nonces change every response.
2. **Four-level escalation ladder.** Every intent carries its current rung and required budget class:
   - **Level 0 — offline reasoning and evidence query:** pure queries over retained `EvidenceSnapshot`s and stored runs; no network. Runs freely inside the LLM token budget.
   - **Level 1 — authorised HTTP re-read:** bounded GET/HEAD or re-check within already-authorised scope and `TargetPolicy`; spends from the relevant follow-up budget and honours rate-limit/backoff rules.
   - **Level 2 — deep instrument acquisition:** browser CDP render, Lighthouse, `axe` or multi-page functional/behavioural trace on bounded page sets; requires `deep_budget` capacity, declared `CostClass` and an available instrument; escalation from Level 1 to Level 2 can be requested by the model within remaining `deep_budget` and policy.
   - **Level 3 — new scope or active probe:** widening path/origin prefixes beyond the approved scope file, enabling an active probe file not previously authorised, or allowing a mutating interaction (`JourneySafetyPolicy::AuthorisedTestEnvironment` actions). Never executable by model choice. The intent enters `blocked` with a structured `ApprovalRequest`.
3. **Approval requests are concrete and bounded.** An `ApprovalRequest` shows the operator the exact scope diff or request specification (method, origin, path prefixes, probe file diff, estimated request count and maximum duration), the originating hypothesis/intent ID and why Level 3 is needed. Free-text model appeals are displayed as context only, never as executable parameters. The operator approves the exact rendered specification, edits/rejects it, or cancels the branch.
4. **Decisions are typed, attributed and auditable.** A human decision is persisted as `OperatorDecision` (opaque ID, intent ID, approved specification hash, actor principal string — username, local operator identifier or chat user ID — decision timestamp, outcome `approved | rejected`, optional note). Only an `approved` decision whose stored specification hash still matches unblocks execution, and execution re-validates `TargetPolicy` and `ExecutionBudget` at send time. Approvals apply only to the exact approved specification, never to a broader later proposal.
5. **Blocked branches do not stall the mission.** While one intent waits in `blocked`, independent intents and the deterministic baseline continue. Cancelling or pausing the mission cancels pending `ApprovalRequest`s; resuming never auto-approves them. Model provider failures escalate through ADR 0024's explicit operator choices and never trigger model substitution to bypass a refusal or budget.

## First slice

- Unit tests for each guard: 3 identical failures stop retries; 3 delayed identical reads stop polling; semantic fingerprint removes CSRF-like fields (verified by fixture pairs differing only in a hidden token) and fires thresholds at 5, 15 and 30.
- Orchestration test: a Level 3 intent becomes `blocked` with a rendered `ApprovalRequest`; other Level 0/1 intents complete meanwhile. Execution with an approval for a different scope hash is refused; execution after exact approval re-checks `TargetPolicy` and succeeds only for the approved path prefix. Audit record names the principal and timestamp.

## Consequences

- Autonomy can run unattended within Level 0–2 budgets while boundaries at Level 3 are genuinely non-bypassable by prompt content or model persistence.
- Operators can receive several `ApprovalRequest`s during active investigations. Grouping or rate-limiting presentation in UI is a presentation concern; the engine still records decisions per approved specification so one approval cannot be replayed onto expanded targets.
- Semantic outcome fingerprints are domain-specific (HTTP/DOM versus browser runtime versus query results); a conservative fingerprint that keeps more distinctions causes at worst a later stagnation stop, never a false pass.
