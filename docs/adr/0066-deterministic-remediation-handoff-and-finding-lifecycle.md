# 0066. Deterministic remediation handoff and finding lifecycle

## Status

Proposed

## Context

`NetzZwergenWacht` already provides finding comparison (`nzw diff`), re-verification (`nzw verify`), exportable verifiable evidence bundles (`nzw evidence verify`, [ADR 0059](0059-exportable-evidence-manifest-and-offline-verifier.md)), evidence-version tracking (`evidence_version`, [ADR 0054](0054-evidence-version-bound-reports.md)), clean-room verification core ([ADR 0063](0063-clean-room-verification-for-findings-and-probes.md)), and an MCP server surface (ADRs [0036](0036-mcp-server-surface-and-boundaries.md) and [0050](0050-mcp-agent-interface-over-the-workbench-service.md)).

However, comparing NZW against `SquirrelScan` (`0.0.199`, `audit-website` fix loop), `SiteOne Crawler` (structured JSON baselines, `aplCode` identifiers and `--ci-max-score-drop` regression checks) and `ARTEX` (`0.7.3` finding lifecycle) highlights a practical product gap:

1. External coding agents and delivery teams do not yet receive one compact, deterministic **remediation handoff envelope** per finding that binds evidence, reproduction context, acceptance criteria and a runnable `nzw verify` selector.
2. Finding state transitions (`open` → `claimed` → `fixed` → `verified` / `unverified` / `regressed` / `waived`) are not yet unified across CLI exports, MCP tools and stakeholder views as a single evidence-gated contract.

Without this contract, NZW's superior evidence model requires manual translation into actionable engineering work and loses ground to SquirrelScan's smoother end-to-end remediation workflow.

## Decision

Introduce a **deterministic remediation handoff contract** and **evidence-gated finding lifecycle** exposed uniformly across CLI export, MCP and future Workbench views:

1. **Compact remediation handoff envelope (typed Rust struct + JSON/Markdown/MCP projection).**
   Each handoff item contains:
   - `finding_id`: stable deterministic fingerprint tied to rule ID, normalised asset/route key and defect class (never an empty string or raw seed URL fallback for page/graph findings);
   - `rule_id`, `category`, `severity`, `evidence_level` and optional `asset_node_id` (linking to ADR 0065's `AssetGraph` when available);
   - `lifecycle_state`: closed enum (`open | claimed | fixed_pending_verification | verified | unverified | regressed | waived`);
   - `evidence_refs`: bounded list of immutable `EvidenceRef`s (including snapshot ID, content hash, redacted excerpt or redacted HTTP wire-pair handle, and `evidence_version` from ADR 0054);
   - `reproduction_summary`: minimal deterministic reproduction context (URL/route, collector/instrument, profile, viewport/locale where relevant, zero raw secrets);
   - `verification_spec`: exact machine-runnable acceptance criterion and selector (e.g. `nzw verify` target/rule/baseline reference or clean-room replay specification under ADR 0063);
   - `source_correlations`: optional array populated only when the ADR 0067 adapter ran (empty otherwise, never conflated with external evidence);
   - `bundle_ref`: optional relative path and digest inside an ADR 0059 evidence bundle.
2. **Evidence-gated lifecycle transitions.**
   - An operator or coding agent may record `claimed` or `fixed_pending_verification` with a note/reference (for example a commit SHA or ticket ID), but **cannot** transition a finding directly to `verified`.
   - `verified` is written exclusively by deterministic verification (`nzw verify`, MCP `nzw_recheck`, or opt-in ADR 0063 clean-room verification) when coverage is complete, required controls hold, `evidence_version` did not mutate mid-run, and the defect is absent under comparable capture conditions.
   - Missing coverage, `429`/challenge responses, unreachable targets or incomparable profiles transition to `unverified` — never `verified` and never silently dropped.
   - Re-appearance of a previously `verified` finding under comparable conditions transitions to `regressed` and preserves the prior verification history.
   - Time-bounded waivers (`FindingWaiver`) remain distinct from `verified` and visibly carry expiry and rationale.
3. **Batchable, LLM-efficient output.**
   - Support grouping handoff envelopes by rule ID or systemic `template_cluster` so coding agents fix root causes in targeted batches rather than page-by-page noise (incorporating the strongest operational lesson from `SquirrelScan`'s `audit-website` loop and `SiteOne`'s structured CI reporting).
   - Provide a machine-readable baseline comparison summary (compatible with CI regression gates: score/finding delta, explicit `unverified_count`, and zero silent coercion of `InsufficientEvidence` into `Pass`).
4. **Honest separation from SaaS project management.**
   - Lifecycle state persists locally inside `EvidenceStore` (and exports cleanly in JSON/Markdown/bundle artefacts) without requiring a remote SaaS tracker or multi-tenant server ([ADR 0061](0061-standalone-tool-with-external-orchestrator-support.md)).

## First slice

- Typed `RemediationHandoff` and `FindingLifecycleState` structs with strict `serde` schema validation (`#[serde(deny_unknown_fields)]` on agent/operator transition inputs).
- Pure transition validator rejecting illegal model/agent jumps (e.g. `open → verified` without a fresh verification receipt, or `fixed_pending_verification → verified` when `unverified_reason` is non-empty).
- CLI export mode and MCP read/claim/recheck projection producing grouped, token-efficient handoff batches over existing `AuditReport`/`ScanDiffReport` records.
- Regression tests verifying redaction, stable fingerprints, round-trip persistence and refusal of unverified closures.

## Consequences

- Closes the practical workflow gap with `SquirrelScan 0.0.199` while going further: every handoff carries cryptographic bundle provenance, clean-room verification criteria and honest `unverified`/`regressed` semantics.
- Gives PMs, SREs and external engineering teams one defensible acceptance artefact linking discovery → fix claim → verified closure.
- Adds lifecycle persistence tables/migrations and requires consistent fingerprint stability across NZW releases (changes to rule IDs or fingerprints must be versioned and documented).

## Status history

- 2026-12-31: Proposed under epic `netzzwergenwacht-cmm` (tracked in `netzzwergenwacht-cmm.3`), building on ADRs 0050, 0054, 0059, 0061 and 0063.
