# 0034. Event Timing and INP measurement methodology

## Status

Proposed

## Context

ADR 0019 fixes the methodology for the performance observations the browser
collector already makes: navigation timing, LCP, CLS, and long tasks, with
observer installation flags gating every value and laboratory (not field)
status. Interaction to Next Paint (INP) is the missing responsiveness
observation and is part of every Core Web Vitals suite a comparable tool ships.

INP has semantics the existing methodology does not cover: it is defined only
when an interaction actually occurred, it is reported through the Event Timing
API rather than a dedicated entry type, and candidate attribution is coarser
than LCP element attribution. ADR 0019 is accepted and immutable, so the new
semantics need their own record rather than an edit.

## Decision

INP is observed via the Event Timing API inside the existing CDP harness,
following and extending the ADR 0019 invariants:

- INP exists only when at least one interaction with event timing was observed.
  A page load without interaction yields `None`, never `0` and never a passing
  responsiveness claim. Absence of interaction is recorded as its own state.
- Every value is gated by explicit observer installation and support flags; a
  missing flag makes the value `None` with the reason recorded.
- INP is the largest interaction latency observed within the capture window
  (the event with the maximum `duration`), reported together with the number of
  observed interactions so bounded captures are not mistaken for distributions.
- Observations remain laboratory measurements from a single instrumented load.
  No CrUX/RUM integration is implied; this ADR does not change that limitation.

## Consequences

Responsiveness joins LCP/CLS with the same honesty guarantees. INP values are
sparse by construction (interaction-dependent), so report surfaces must render
"no interaction observed" as a first-class state rather than an empty metric.
Long Animation Frames and main-thread breakdowns remain deferred and would
extend this record if taken on.
