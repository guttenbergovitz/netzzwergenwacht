# 0062. Evidence-gated operational lessons in shadow mode

## Status

Accepted

## Context

`ApplicationMemory` (`src/patrol/memory.rs`) tracks per-origin pages, evidence freshness and historical anomalies across recurring local patrols. It does not retain structured operational lessons learned from resolved findings, waivers or completed verification runs (for example, that a recurring pattern on an application was already confirmed, rejected as a false positive, or yielded an inconclusive retest).

Allowing a language model to append free-text notes into persistent patrol memory would violate ADR 0005 (non-authoritative AI) and ADR 0016 (measurement honesty): unverified guesses could harden into future instructions, false positives could reinforce themselves, and notes from one origin could contaminate another.

An adjacent offensive-security tool (`ARTEX`, `docs/rsi-lessons.md`) demonstrates a safer pattern: deterministic, evidence-gated lesson extraction keyed by `(cue, action, evidence)` with explicit retraction when a disposition changes, rolled out via an `off` / `shadow` / `inject` switch so selection can be measured before affecting prompts.

## Decision

1. **Deterministic extraction, never model-authored memory.** Operational lessons are created only by pure Rust rules from terminal, evidence-backed outcomes — never from free-form LLM summaries or open/pending findings:
   - `positive`: a finding confirmed by deterministic evidence or reproduced on verification;
   - `negative`: a finding explicitly waived, marked false positive or rejected by operator disposition with a recorded reason;
   - `caution`: a previously confirmed finding whose latest completed verification returned `inconclusive` or `not_established`.
   Every lesson requires a non-empty `cue`, bounded `action` (plain, sanitised ASCII/UTF-8 text capped at 320 characters) and at least one evidence link (`source_kind`, `source_id`). Empty cue, action or evidence is refused.
2. **Idempotent evidence links and retraction.** Evidence rows are keyed uniquely by `(lesson_id, source_kind, source_id)` so re-running extraction never inflates support counts. When a finding disposition reverses (for example, a waiver expires or a retest contradicts an earlier outcome), the prior evidence row is marked with `withdrawn_at` rather than deleted. A lesson whose live support count drops to zero transitions to `retired` and leaves active selection.
3. **Strict single-origin scope isolation.** A lesson derived from a patrol or audit of one canonical `ApplicationId` is visible only to runs targeting that exact `ApplicationId`. Multi-origin portfolio runs do not mint new lessons; retraction still runs against existing lessons whose source disposition changed. No lesson crosses between unrelated applications or enters external orchestrator bundles without explicit operator selection.
4. **Rollout modes: `off`, `shadow`, `inject`.** Controlled by explicit configuration (default `off`):
   - `off`: no selection, no logging, no prompt modification;
   - `shadow`: extract, select and record which lessons *would* have been surfaced alongside run diagnostics (token/character count, IDs, kinds, live support), without inserting anything into model prompts;
   - `inject`: append a bounded, code-owned block (at most 8 lessons and 1,800 characters, ordered `positive`, then `negative`, then `caution`, then live support, then recency) framed as untrusted historical context under ADR 0052. Prompt templates remain owned by Rust code; editable configuration cannot remove epistemic disclaimers.
5. **Advisory only.** Even in `inject` mode, lessons never suppress deterministic analysers, never skip required collectors, never downgrade `InsufficientEvidence` and never modify findings or policy verdicts.

## First slice

- Pure unit tests cover extraction refusal on pending/open findings or empty cue/action/evidence, idempotent re-extraction (support stays 1), retraction via `withdrawn_at` and automatic retirement when live support reaches 0, and single-origin scope isolation across two `ApplicationId`s.
- Default mode (`off`) produces byte-identical prompts and reports compared to current behaviour; `shadow` mode records selected lesson IDs and counts without modifying any prompt sent to a mock `LlmProvider`.
- Bounded rendering test enforces the 8-lesson / 1,800-character cap and verifies negative disposition suffixes survive truncation.

## Consequences

- `KommandantZwerg` and patrol specialists gain an auditable, self-retracting institutional memory without letting models rewrite their own prompts or contaminate deterministic checks.
- Starting in `shadow` mode lets empirical evaluation (Bead `netzzwergenwacht-yi2.12`) measure whether surfaced lessons reduce repeated low-value proposals before enabling prompt injection.
- Storing lessons and evidence links adds modest local storage alongside `ApplicationMemory` and inherits existing retention/redaction rules (no response bodies, markers or credentials inside `cue` or `action`).

## Status history

- 2026-12-29 (`netzzwergenwacht-yi2.15`): promoted to `Accepted` and implemented the core module in `src/patrol/lessons.rs` (`LessonStore`, `OperationalLesson`, `LessonEvidence`, `LessonDisposition`, `LessonMode`, `LessonSelectionOutput`), attached via `#[serde(default)] pub lessons: LessonStore` on `ApplicationMemory`. Enforces blank/pending refusal, idempotent `(source_kind, source_id)` links, `withdrawn_at_unix_secs` retraction and automatic `retired` status at zero live support, single-`ApplicationId` isolation, multi-origin no-mint rule, `320`-char action cap preserving negative suffixes, `8`-lesson/`1,800`-char block cap, and `Off` / `Shadow` / `Inject` modes (default `Off`; `Inject` framed with `NonceEnvelope` under ADR 0052). Patrol CLI/TOML mode flag wiring follows once empirical benchmark evaluation (`netzzwergenwacht-yi2.12`) measures shadow-mode value.
