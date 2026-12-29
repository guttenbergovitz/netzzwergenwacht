# 0054. Evidence-version-bound reports

## Status

Accepted

## Context

`EvidenceSnapshot` is the authoritative record for deterministic analysis, and ADR 0041 to ADR 0048 establish that stored verdicts are read back, never recomputed on presentation. Investigation, patrol and LLM-assisted summaries, however, are produced asynchronously over a set of observations that can grow while a run continues (follow-up queries, bound traffic or probe references, new waivers or operator hints, or additional snapshots acquired during the same mission).

Without binding generated narrative and report bindings to the exact evidence set they were derived from, a summary written at minute five can be saved at minute ten over a report whose findings or evidence changed at minute six. The stored verdicts would still be authoritative, but the human or AI reader would read narrative and citations describing an older state without any signal that the two disagree.

## Decision

1. **Evidence-set version on generated report state.** Persisted generated reports (`InvestigationReport`, AI-assisted summaries on patrol or audit reports, and hypothesis evaluation sets persisted together) carry `evidence_version: u64` and an `evidence_digest` (SHA-256 over the canonical sorted list of `EvidenceRef` identities plus bound `Finding`/`Hypothesis` revisions that the report cites).
2. **Optimistic write on persistence.** Writing or updating a generated report requires passing the `evidence_version` that the writer read. The storage service rejects the write with a typed conflict error when the current version differs. Callers regenerate from a fresh read rather than overwriting.
3. **Version advances on cited-set changes.** `evidence_version` increments when bound evidence references, cited hypothesis statuses, waivers affecting the cited findings, or the cited observation set change. Merely displaying a report or reading snapshots never changes it.
4. **Stale reports are labelled, never silently served as current.** When `report_evidence_version != current_evidence_version`, readers (`LocalWorkbench`, TUI, HTML/Markdown export and MCP agent summaries) mark the narrative section as derived from an earlier evidence version and show the current version alongside it. Deterministic verdicts and findings continue to render from their stored authoritative values; the version flag governs narrative and AI-derived evaluation text only, and never triggers recomputation of stored verdicts on read.
5. **Partial snapshots stay explicit.** A report generated from a partial capture (where a snapshot is omitted or unavailable, as allowed by existing offline viewing rules) records that the full evidence set was not present and cannot be marked `complete` until regenerated against complete inputs.

## First slice

- Persistence unit tests store a report at `evidence_version = 1`, advance the version by binding a new evidence reference, and assert that a write using `evidence_version = 1` fails with a version-conflict error and leaves the stored report untouched.
- A service test changes a cited hypothesis status or waiver and verifies both that the version increments and that the read view reports stale narrative while returning the unchanged stored deterministic verdict.
- Offline loading of an existing report without the new field defaults explicitly to version `0` and renders narrative with the "unversioned" marker rather than pretending it matches current evidence.

## Consequences

- AI-generated summaries and human-facing narrative cannot silently overwrite or contradict newer evidence.
- Long investigations that change cited evidence frequently will occasionally pay one regeneration pass for rejected writes; regeneration is bounded by the existing LLM budget and never loops automatically more than once per user action without backoff.
- Schema additions are additive with explicit defaults for older stored reports, preserving forward read of historical records.

## Status history

- 2026-12-29 (`netzzwergenwacht-yi2.3`): promoted to `Accepted` and implemented the core module in `src/investigation/evidence_version.rs` (`EvidenceVersionStamp`, `NarrativeFreshness`, `VersionConflictError`, `compute_evidence_digest`, `evaluate_narrative_freshness`, `VersionedReportSlot`). `InvestigationReport` now carries `#[serde(default)]` `evidence_version` (`1` for newly built reports, `0` / `Unversioned` when deserialising legacy reports), canonical order-independent SHA-256 `evidence_digest` over cited `EvidenceRef`s and hypothesis states, and `evidence_partial` (`ctx.snapshot.is_none()`). `VersionedReportSlot` enforces optimistic writes rejecting stale versions without mutating stored data. Relational persistence of version columns in `EvidenceStore` (`SCHEMA_VERSION` bump) and UI/MCP stale-narrative badge rendering remain additive follow-ups alongside ADR 0057.
