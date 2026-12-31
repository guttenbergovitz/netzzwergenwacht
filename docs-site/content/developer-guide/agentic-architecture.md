+++
title = "Agentic architecture"
description = "How KommandantZwerg, Rig 0.47.2 tool RAG, typed intents, dual budgets, L0–L3 approvals, nonce framing, evidence gates, lineage and clean-room verification fit together."
weight = 3
+++

NetzZwergenWacht uses `rig-core` (`0.47.2`) strictly inside the boundary set by [ADR 0008](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0008-rig-and-nzw-responsibility-boundary.md): Rig handles model transport, structured tool schemas and vector retrieval; Rust owns scope, `TargetPolicy`, budgets, state transitions and evidence integrity.

## Implemented mechanics

| Component | Code location | What it guarantees |
| --- | --- | --- |
| Dynamic tool catalogue (`ADR 0060`) | `src/investigation/catalogue/`, `src/investigation/loop_catalogue.rs`, `src/config.rs` | 40-tool catalogue indexed with Rig `InMemoryVectorIndex` (`search_tools`, `describe_tool`, `invoke_tool`). Retrieval proposes candidates only; Rust builds `CatalogueTool::init(state, context)` with trusted `Arc<ToolRunContext>`. Offline feature-hash default; optional loopback-only HTTP embedder (`[embedder]` / `--embedder-*`) rejects public hosts. |
| Typed acquisition intents (`ADR 0055`) | `src/investigation/acquisition/`, `src/investigation/loop_acquisition.rs` | Closed `AcquisitionRequest` enum (`FetchHttpObservation`, `RenderPageWithBrowser`, `RunDiagnosticQuery`, `CompareWithRetainedRun`, `RequestL3Approval`) with `#[serde(deny_unknown_fields)]` and closed `EvidenceQuerySpec`. |
| Dual budgets & quiet mode (`ADR 0055`) | `src/investigation/acquisition/budget.rs`, `scheduler.rs` | Baseline deterministic spend is isolated from model proposals. Follow-up work and Level 2 browser renders consume separate pools under one shared deadline. Unchanged wake fingerprints suppress redundant LLM wakes. |
| Escalation ladder & loop guards (`ADR 0056`) | `src/investigation/escalation/` | L0–L3 rungs, code-level loop guards, duplicate-refusal caps and discovery call caps. |
| Level 3 approval verification & TUI modal (`ADR 0056`) | `src/investigation/escalation/approval.rs`, `src/tui/state/approvals.rs`, `src/tui/views/approvals.rs` | SHA-256 `ApprovalSpec` hash binding `ApprovalRequest` and attributed `OperatorDecision`, pre-send re-verification of `TargetPolicy`/scope, plus `Zwergenleitstand` modal (`A`) for approve/reject, decision audit log and per-intent steering. |
| Nonce-framed untrusted input (`ADR 0052`) | `src/intelligence/framing.rs` | 128-bit per-run `<evidence-{token}>` delimiters, control/`BiDi` stripping, `boundary_spoof_attempts` counter, `8 KiB` / `32 KiB` byte budgets with explicit truncation metadata and static specialist system prompts. |
| Hypothesis evidence gate (`ADR 0053`) | `src/investigation/evidence_gate.rs` | Pure `EvidenceRequirement` gate (`ObservationPresence`, `BaselineContrast`, `NegativeControl`) and collector-outcome check covering all follow-up tools before `Supported`/`Rejected` persists. |
| Evidence-version-bound reports (`ADR 0054`) | `src/investigation/evidence_version.rs` | Canonical SHA-256 `evidence_digest`, `evidence_version` (`0` = unversioned legacy), `evidence_partial` and `VersionedReportSlot` optimistic writes. |
| Probe lineage graph (`ADR 0057`) | `src/investigation/lineage.rs`, `src/evidence_store/lineage.rs`, `src/evidence_store/schema.rs` | Typed `LineageGraph` + `MIGRATION_V12` tables (`lineage_nodes` / `lineage_edges`; store currently at **`SCHEMA_VERSION = 16`**) with `save_lineage_graph`/`load_lineage_graph`, six edge kinds, hash-bound `Produced` links, immutable `OperatorDecision` nodes and writer authority. |
| Verifiable evidence bundles (`ADR 0059`) | `src/evidence_bundle.rs`, `src/cli/evidence.rs` | Zero-new-dependency deterministic stored-ZIP exporter (`export_bundle_atomic`) with probe privacy guard, plus offline `nzw evidence verify` separating `internal_consistency` from `external_digest` (exit codes `0` / `1` / `2` / `3`). |
| Operational lessons in shadow mode (`ADR 0062`) | `src/patrol/lessons.rs` | Deterministic single-`ApplicationId` lessons (`Positive` / `Negative` / `Caution`) with idempotent links, `withdrawn_at_unix_secs` retraction, `Off` / `Shadow` / `Inject` rollout (default `Off`) and `NonceEnvelope` framing on `Inject`. |
| Clean-room verification (`ADR 0063`) | `src/investigation/clean_room.rs` | Stage 1 model-free deterministic replay plus Stage 2 blind prompt/tool isolation, fresh CSPRNG `nzw-verify-*` marker and baseline version mutation check. |
| Provider auth profiles (`ADR 0064`, partial) | `src/auth.rs`, `src/cli/auth.rs`, `src/intelligence/mod.rs` | Non-secret `auth-profiles.toml` (`0o600`), direct argv `--method command`, `RigCompletionProvider::from_auth_profile` and strict `is_opencode_host` routing (OS keyring & RFC 8628 device flow pending). |

## Proposed next tier (`ADRs 0065–0067`)

- **Dual-graph asset & exploration architecture (`ADR 0065`, `Proposed`):** `src/investigation/asset_graph.rs` + `src/evidence_store/asset_graph.rs` (`MIGRATION_V16`: `asset_nodes`, `asset_edges`, `targets_asset`) with live write-through on `nzw scan`, `LineageGraph` persistence + live write-through on `nzw investigate` (`MIGRATION_V12`), `AcquisitionScheduler::run_authorised_batch` + `PlannerWorkerCoordinator` (bounded concurrent execution, single-writer executor commits, wake-fingerprint deduplication) and nonce-framed `asset_overview`/`coverage_gaps` projections. Multi-round planner integration into `run_investigation` remains open.
- **Deterministic remediation handoff & finding lifecycle (`ADR 0066`, `Proposed`):** `src/remediation.rs` + `src/evidence_store/lifecycle.rs` (`MIGRATION_V15`) + `--format handoff` + read-only `nzw_list_lifecycles`; MCP claim/recheck mutations and live `evidence_version` forwarding remain open.
- **Optional source-repository correlation (`ADR 0067`, `Proposed`):** `src/source_correlation.rs` — opt-in, read-only, bounded, symlink-safe and secret-skipping adapter wired via `--source-repo <PATH>` on `nzw check|report --format handoff`, keeping runtime evidence authoritative (`unverified_by_runtime: true`).

## Remaining integration follow-ups

- Live UI/store wiring for stale-narrative badges (`ADR 0054`), full lineage write-through (`ADR 0057`), CLI/Workbench bundle export (`ADR 0059`) and live mid-run L3 steering hook (`ADR 0056`).
- OS keyring backend, `nzw doctor` keyring probe and optional RFC 8628 device flow (`ADR 0064`).

The companion file [`docs/architecture/agentic-loop-and-trust-boundaries.md`](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/architecture/agentic-loop-and-trust-boundaries.md) tracks detailed trust-boundary status in code.
