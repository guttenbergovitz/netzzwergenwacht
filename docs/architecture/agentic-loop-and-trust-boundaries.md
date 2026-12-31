# Agentic Loop and Trust Boundaries

> **Status**: Living companion describing implemented behaviour on `develop` alongside clearly labelled `Proposed` ADRs. Never treat a `Proposed` section as active protection.

This document maps how `KommandantZwerg` runs agentic investigations (`src/investigation/`), which code-enforced boundaries apply today, and which follow-on safeguards are planned. It complements [intelligence-layer.md](intelligence-layer.md) and [security-model.md](security-model.md).

## 1. Implemented architecture (`develop`)

The investigation orchestrator combines deterministic collection with Rig-backed tool selection while keeping policy, scope, budgets and state transitions in Rust (ADRs [0005](../adr/0005-agentic-investigation-architecture.md), [0008](../adr/0008-rig-and-nzw-responsibility-boundary.md), [0055](../adr/0055-typed-acquisition-intents-and-dual-budgets.md), [0056](../adr/0056-escalation-ladder-loop-guards-and-approvals.md), [0060](../adr/0060-dynamic-tool-catalogue-and-rag-selection.md)):

| Concern | Implementation | Status |
| --- | --- | --- |
| Dynamic tool discovery | 40-tool catalogue backed by Rig `0.47.2` `InMemoryVectorIndex` (`src/investigation/catalogue/`, `loop_catalogue.rs`). Offline feature-hash default; optional loopback-only HTTP embedder configurable via `[embedder]` TOML and `nzw investigate --embedder-{url,model,api}` (`InvalidEmbedderConfig` rejects public hosts; unreachable endpoints fall back to offline ranking). | Implemented (ADR 0060) |
| Typed follow-up requests | Closed `AcquisitionRequest` enum (`FetchHttpObservation`, `RenderPageWithBrowser`, `RunDiagnosticQuery`, `CompareWithRetainedRun`, `RequestL3Approval`) with `#[serde(deny_unknown_fields)]` and closed `EvidenceQuerySpec` (`src/investigation/acquisition/`). | Implemented (ADR 0055) |
| Intent lifecycle & dual budgets | Private `AcquisitionIntent.state` mutated only by `AcquisitionScheduler`; baseline pool protected from model proposals; separate `follow_up` and `deep_budget` (L2 browser render) pools under one shared deadline; quiet-mode `last_wake_fingerprint`. | Implemented (ADRs 0055, 0056) |
| Escalation & loop guards | L0–L3 rungs, code-level loop guards (`src/investigation/escalation/guards.rs`), duplicate-refusal caps and discovery call caps. | Implemented (ADR 0056) |
| Level 3 approvals | SHA-256 `ApprovalSpec` hash binding `ApprovalRequest` and attributed `OperatorDecision`; pre-send re-verification of `TargetPolicy`, origin and path prefixes (`src/investigation/escalation/approval.rs`). Interactive `Zwergenleitstand` TUI modal (`A` key) approves/rejects specs, logs decisions and steers queued intents (`src/tui/state/approvals.rs`, `src/tui/views/approvals.rs`). | Implemented (ADR 0056; live mid-run hook awaits cooperative cancellation `e34.1.13`) |
| Nonce-framed untrusted input | `NonceEnvelope` (`src/intelligence/framing.rs`) wraps all untrusted fields in per-run 128-bit `<evidence-{token}>` delimiters, strips control/`BiDi` characters, counts `boundary_spoof_attempts`, emits explicit `{"truncated":true,"original_bytes":N}` metadata under `8 KiB`/`32 KiB` byte caps, and keeps hypothesis/anomaly text out of specialist system prompts. | Implemented ([ADR 0052](../adr/0052-nonce-framed-untrusted-model-input.md); structural escape prevention only — does not eliminate persuasive text inside the block) |
| Hypothesis evidence gate | Pure `evaluate_evidence_gate` (`src/investigation/evidence_gate.rs`) checks `ObservationPresence`, `BaselineContrast` and `NegativeControl` roles plus `required_collector_captured` across all follow-up tools before persisting `Supported` or `Rejected`. | Implemented ([ADR 0053](../adr/0053-deterministic-hypothesis-evidence-gate.md)) |
| Evidence-version-bound reports | `evidence_version` (`0` = unversioned legacy), order-independent SHA-256 `evidence_digest`, `evidence_partial` and `VersionedReportSlot` optimistic writes (`src/investigation/evidence_version.rs`). | Implemented (ADR 0054 core; store column migration & UI stale badge follow with ADR 0057) |
| Probe lineage graph | Typed `LineageGraph` (`src/investigation/lineage.rs`) + `EvidenceStore` `MIGRATION_V12` (`lineage_nodes`/`lineage_edges`) validating per-kind states, six edge kinds, hash-bound `Produced` edges and single-writer authority. | Implemented (ADR 0057 core & schema; store write-through wiring pending) |
| Verifiable evidence bundles | Pure-Rust deterministic stored-ZIP exporter (`export_bundle_atomic`) and in-place offline verifier (`verify_bundle`, `nzw evidence verify`) separating `internal_consistency` from `external_digest` (`src/evidence_bundle.rs`, `src/cli/evidence.rs`). | Implemented (ADR 0059 core & CLI; Workbench export action pending) |
| External orchestrator boundary | Standalone-first tool; optional one-way invocation via CLI/JSON, local MCP stdio or exported artefacts; no shared database or callback credentials. | Accepted policy (ADR 0061; handbook guide and contract test pending) |

## 2. Active trust boundaries

| Boundary | Enforced today | Known gap |
| --- | --- | --- |
| Model → network | Every request passes `TargetPolicy` validation and DNS pinning at dial time (`build_pinned_client` / `resolve_and_validate`). Private/loopback targets require explicit `--allow-private`. | Live mid-run steering hook from the TUI L3 approvals modal into running agent loops awaits cooperative cancellation wiring (`e34.1.13`). |
| Model → tool catalogue | Tool RAG only selects candidates; Rust code constructs `CatalogueTool::init(state, context)` with trusted `Arc<ToolRunContext>`. Unknown fields are rejected. | Loopback embedder settings are configurable via `[embedder]` TOML and `--embedder-{url,model,api}`; public hosts are rejected. |
| Untrusted content → model | Per-run 128-bit `NonceEnvelope` delimiters (`src/intelligence/framing.rs`), control/`BiDi` stripping, `boundary_spoof_attempts` counter, `8 KiB`/`32 KiB` byte caps with explicit truncation metadata, and static specialist system prompts. | Structural escape prevention only — persuasive text inside the envelope remains untrusted data; MCP JSON contract marks `untrusted` fields without per-run tags. |
| Model verdict → hypothesis status | Pure `evaluate_evidence_gate` (`src/investigation/evidence_gate.rs`) covers all offline and non-offline follow-up tools, derives real `BaselineContrast` (`src_words` vs `dom_words` or paired refs) and `NegativeControl` (`ProbeExchange`/control refs) lookups via `requirement_for_tool`/`lookup_from_evidence`, checks `required_collector_captured`, records `gate_reason` and `missing_evidence`, and forces `Inconclusive` on uncited/failed/skipped/unavailable claims. | Full multi-step probe lineage links arrive with [ADR 0057](../adr/0057-probe-lineage-graph-over-immutable-snapshots.md) and clean-room verification with [ADR 0063](../adr/0063-clean-room-verification-for-findings-and-probes.md). |
| Session control | `check`, `scan`, `investigate` and `patrol` honour cooperative `CancellationSignal` (cancelled investigations cancel pending L3 approvals; cancelled patrols skip writing retained memory). | Live mid-run steering hook from TUI modal into running agent loops remains follow-up work. |

## 3. Remaining follow-up integration

All agentic trust, verification and feedback ADRs (`0052`, `0053`, `0054`, `0057`, `0059`, `0062`, `0063`) are `Accepted` with core modules implemented on `develop`. Remaining integration work includes:

- Wiring `LineageGraph` write-through into `EvidenceStore` during live investigation runs and surfacing `NarrativeFreshness` stale badges in TUI/Workbench (ADRs 0054, 0057).
- Wiring `export_bundle_atomic` into Workbench export actions and `EvidenceStore` snapshot packagers (ADR 0059).
- Expanding the benchmark suite beyond synthetic localhost fixtures to a real-world corpus across NZW, `SquirrelScan 0.0.199` and `SiteOne Crawler` (`netzzwergenwacht-cmm.5`, `netzzwergenwacht-cmm.6`).
- External orchestrator invocation guide and contract test (ADR 0061).

## 4. Proposed next architectural tier (`Proposed` — not yet implemented)

The following `Proposed` ADRs expand NZW's graph-driven exploration, remediation workflow and optional source correlation without weakening existing trust boundaries or NZW's MIT clean-room baseline (epic `netzzwergenwacht-cmm`):

- **Dual-graph asset & exploration architecture with planner–worker orchestration ([ADR 0065](../adr/0065-dual-graph-asset-and-exploration-architecture.md), `Proposed`)**: adds a persistent cross-run `AssetGraph` coupled to ADR 0057's live `LineageGraph`, plus bounded concurrent workers executing typed `AcquisitionIntent`s under single-writer Rust authority and redacted wire-pair references.
- **Deterministic remediation handoff & finding lifecycle ([ADR 0066](../adr/0066-deterministic-remediation-handoff-and-finding-lifecycle.md), `Proposed`)**: compact CLI/MCP handoff envelope binding `EvidenceRef`, `evidence_version`, verification selectors and evidence-gated transitions (`open | claimed | fixed_pending_verification | verified | unverified | regressed | waived`).
- **Optional source-repository correlation adapter ([ADR 0067](../adr/0067-optional-source-repository-correlation-adapter.md), `Proposed`)**: read-only, bounded, opt-in post-analysis correlation mapping external findings to candidate source files/routes/templates while keeping the core engine strictly black-box and runtime observations authoritative.

## 4. Deliberate non-goals

Per [ADR 0061](../adr/0061-standalone-tool-with-external-orchestrator-support.md), NZW does not adopt:

- A multi-tenant remote control plane, RBAC server, PostgreSQL backend or alert-routing pipeline.
- Arbitrary shell/proxy execution or offensive exploit primitives.
- Unsupervised prompt self-modification or automatic rewriting of deterministic verdicts by language models.
