+++
title = "Agentic architecture"
description = "How KommandantZwerg, Rig tool RAG, typed intents, dual budgets and planned trust gates fit together."
weight = 3
+++

NetzZwergenWacht uses `rig-core` (`0.47.2`) strictly inside the boundary set by [ADR 0008](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0008-rig-and-nzw-responsibility-boundary.md): Rig handles model transport, structured tool schemas and vector retrieval; Rust owns scope, `TargetPolicy`, budgets, state transitions and evidence integrity.

## Implemented mechanics (`develop`)

| Component | Code location | What it guarantees |
| --- | --- | --- |
| Dynamic tool catalogue (ADR 0060) | `src/investigation/catalogue/`, `src/investigation/loop_catalogue.rs` | 40-tool catalogue indexed with Rig `InMemoryVectorIndex` (`search_tools`, `describe_tool`, `invoke_tool`). Retrieval proposes candidates only; Rust builds `CatalogueTool::init(state, context)` with trusted `Arc<ToolRunContext>`. Offline feature-hash default; optional loopback HTTP embedder rejects public hosts. |
| Typed acquisition intents (ADR 0055) | `src/investigation/acquisition/`, `src/investigation/loop_acquisition.rs` | Closed `AcquisitionRequest` enum (`FetchHttpObservation`, `RenderPageWithBrowser`, `RunDiagnosticQuery`, `CompareWithRetainedRun`, `RequestL3Approval`) with `#[serde(deny_unknown_fields)]` and closed `EvidenceQuerySpec`. |
| Dual budgets & quiet mode (ADR 0055) | `src/investigation/acquisition/budget.rs`, `scheduler.rs` | Baseline deterministic spend is isolated from model proposals. Follow-up work and Level 2 browser renders consume separate pools under one shared deadline. Unchanged wake fingerprints suppress redundant LLM wakes. |
| Escalation ladder & loop guards (ADR 0056) | `src/investigation/escalation/` | L0–L3 rungs, code-level loop guards, duplicate-refusal caps and discovery call caps. |
| Level 3 approval verification (ADR 0056) | `src/investigation/escalation/approval.rs` | SHA-256 `ApprovalSpec` hash binding `ApprovalRequest` and attributed `OperatorDecision`. `verify_approved_target` re-checks `TargetPolicy`, origin and path prefixes at send time. Interactive TUI UI is not built yet. |

## Planned safeguards (`Proposed` — not yet implemented)

These ADRs define the next steps for hardening agentic trust, traceability and verification:

- **Per-run nonce framing ([ADR 0052](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0052-nonce-framed-untrusted-model-input.md)):** replaces static `OPEN_TAG`/`CLOSE_TAG` delimiters with ≥128-bit per-run tokens, escapes all interpolated contexts (including catalogue observations and patrol evidence), keeps untrusted text out of system prompts, counts `boundary_spoof_attempts` and adds explicit `truncated: true` byte-budget markers.
- **Deterministic hypothesis evidence gate ([ADR 0053](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0053-deterministic-hypothesis-evidence-gate.md)):** extends today's failed-tool / uncited-query checks into a pure `EvidenceRequirement` gate (`ObservationPresence`, `BaselineContrast`, `NegativeControl`) over both offline and non-offline tools, forbidding auto-attached unreferenced findings and ensuring release readiness consumes only gate-approved statuses.
- **Evidence-version-bound reports ([ADR 0054](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0054-evidence-version-bound-reports.md)):** binds generated narratives to `evidence_version` and SHA-256 `evidence_digest` with optimistic writes and honest stale/unversioned markers.
- **Probe lineage graph ([ADR 0057](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0057-probe-lineage-graph-over-immutable-snapshots.md)):** persists typed `lineage_nodes` and six edge kinds (`motivated_by`, `produced`, `supports`, `refutes`, `approved_by`, `supersedes`) alongside immutable snapshots so operators can audit what was tried, approved and proven without mixing facts and model narrative.
- **Verifiable evidence bundles ([ADR 0059](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0059-exportable-evidence-manifest-and-offline-verifier.md)):** exports atomic ZIP bundles with `manifest.json` (no probe bodies or secrets) and offline `nzw evidence verify` separating `internal_consistency` from `external_digest`.
- **Operational lessons in shadow mode ([ADR 0062](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0062-evidence-gated-operational-lessons-in-shadow-mode.md)):** deterministic, single-origin lessons (`positive`, `negative`, `caution`) with `withdrawn_at` retraction and `off` / `shadow` / `inject` rollout (default `off`).
- **Clean-room verification ([ADR 0063](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0063-clean-room-verification-for-findings-and-probes.md)):** deterministic read-only replay first (model-free), then an opt-in blind session stripped of finding metadata and bound to fresh engine-owned markers and controls.

The companion file [`docs/architecture/agentic-loop-and-trust-boundaries.md`](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/architecture/agentic-loop-and-trust-boundaries.md) tracks the exact active trust-boundary gaps in code.
