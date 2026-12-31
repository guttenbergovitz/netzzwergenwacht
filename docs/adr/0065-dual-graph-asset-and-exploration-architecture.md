# 0065. Dual-graph asset and exploration architecture with planner–worker orchestration

## Status

Proposed

## Context

`NetzZwergenWacht` already models structural dependencies inside a single crawl (`ApplicationGraph` and `ResourceGraph`) and persists a typed, single-writer investigation provenance graph (`LineageGraph` in `src/investigation/lineage.rs`, `EvidenceStore` `MIGRATION_V12`, [ADR 0057](0057-probe-lineage-graph-over-immutable-snapshots.md)). However, two limitations remain when comparing NZW against graph-driven agentic platforms such as `ARTEX` (`0.7.3`, AGPL-3.0):

1. **No persistent cross-run Asset Graph.** Today, structural observations live per run or inside patrol institutional memory summaries (`src/patrol/memory.rs`). Repeated investigations over the same target cannot query a single, versioned topology of origins, routes, endpoints, shared templates/components, authentication boundaries and external dependencies linked back to immutable `EvidenceSnapshot` hashes.
2. **Sequential planner execution over partial lineage state.** While `AcquisitionScheduler` already enforces dual budgets, L0–L3 escalation rungs, loop guards and `OperatorDecision` approvals (ADRs [0055](0055-typed-acquisition-intents-and-dual-budgets.md) and [0056](0056-escalation-ladder-loop-guards-and-approvals.md)), live write-through from the orchestrator into `lineage_nodes` and `lineage_edges` is not yet wired, and the planner does not yet dispatch typed `AcquisitionIntent`s to bounded concurrent workers woken by committed graph discoveries.

Excluding graph-native exploration from scope would leave NZW structurally weaker on complex, multi-surface web applications. At the same time, copying code from `ARTEX` is prohibited by its `AGPL-3.0` licence, and NZW's MIT clean-room architecture must preserve its evidence-first, deterministic-core and single-writer invariants.

## Decision

Adopt a clean-room **dual-graph architecture** and **closed-loop planner–worker orchestration** over NZW's existing `EvidenceStore` (Turso), `AcquisitionScheduler` and `LineageGraph` foundations:

1. **Asset Graph (cross-run, per-application topology).**
   - Persisted in dedicated relational tables alongside snapshots (forward migration on top of `SCHEMA_VERSION = 14`; `EvidenceSnapshot` schemas remain unchanged).
   - Typed node kinds represent externally observable application topology: `origin`, `host`, `route_pattern`, `endpoint`, `template_cluster`, `shared_asset`, `auth_boundary`, and `external_dependency`.
   - Typed edge kinds capture structural relationships only: `serves`, `routes_to`, `links_to`, `depends_on`, `rendered_by`, `protected_by`, and `calls`.
   - Every node and edge retains provenance (`first_seen_run_id`, `last_seen_run_id`, `evidence_snapshot_id`, content hash) and obeys secret redaction (no raw cookies, `Authorization` headers, query secrets or unredacted response bodies).
   - Stale or unobserved assets are marked with explicit observation state (`active | unseen_in_latest | retired_by_evidence`); absence from a partial crawl never deletes or falsely retires an asset.
2. **Exploration Graph (per-mission execution state).**
   - Extends [ADR 0057](0057-probe-lineage-graph-over-immutable-snapshots.md) by wiring live orchestrator write-through for `mission_goal`, `acquisition_intent`, `hypothesis`, `operator_decision` and external anchors (`snapshot`, `finding`, `probe_run`).
   - Adds explicit cross-graph anchor edges (`targets_asset`, linking intents/hypotheses/findings to `AssetGraph` node IDs) so coverage gaps and systemic template defects can be queried directly across both graphs.
3. **Closed-loop planner–worker execution.**
   - **Planner**: evaluates stakeholder/mission goals, inspects bounded summaries of both graphs (uncovered assets, open hypotheses, stale findings, budget remaining, `last_wake_fingerprint`), and proposes typed `AcquisitionIntent`s (`ADR 0055`). The planner never executes network I/O or writes factual graph edges.
   - **Workers**: a bounded pool (`ExecutionBudget::max_concurrency`) of deterministic Rust workers claims authorised intents from `AcquisitionScheduler`, executes the corresponding collector/browser/query/probe under `TargetPolicy`, DNS pinning, `CancellationSignal` and dual budgets, persists the resulting immutable `EvidenceSnapshot` or redacted HTTP wire-pair reference, commits `produced` edges with content hashes, updates the `AssetGraph`, and notifies the planner only when the wake fingerprint changes.
   - **Deterministic floor**: when no LLM provider is configured, deterministic collection, `AssetGraph` updates, `ResourceGraph` checks and graph-backed coverage reporting still run with zero model dependencies.
4. **Single-writer authority and licence boundary.**
   - Only typed Rust executor/storage services insert factual nodes and edges. Models receive bounded read-only graph projections (`asset_overview`, `lineage_overview`, `coverage_gaps`, `node_detail`) wrapped in ADR 0052 `NonceEnvelope` framing.
   - All design and code are original MIT-licensed Rust work inspired conceptually by dual-graph agentic exploration; zero code or prompts are copied from `ARTEX` (`AGPL-3.0`).
5. **Bounded wire-pair evidence references.**
   - Where HTTP probes or active checks produce findings, the executor may attach a redacted, size-bounded request/response wire-pair reference (`EvidenceRef`) tied to the immutable snapshot hash, matching the redaction rules of ADR 0021 and ADR 0023.

## First slice

- Forward `EvidenceStore` migration creating `asset_nodes`, `asset_edges` and cross-graph `targets_asset` links without altering `EvidenceSnapshot`.
- Live write-through of `LineageGraph` (`ADR 0057`) during `nzw investigate` runs with offline reconstruction tests.
- Bounded `asset_overview` and `coverage_gaps` read-only queries exposed to both the offline query engine and the planner prompt summary.
- Deterministic planner–worker harness test using a mock provider and loopback fixture server confirming: concurrent bounded intent execution, wake-on-new-discovery deduplication, refusal of model-initiated factual edge writes, and honest `unseen_in_latest` marking under partial coverage.

## Consequences

- Closes the core architectural gap with graph-driven agentic platforms while preserving NZW's stronger deterministic, evidence-honest and single-writer guarantees.
- Enables cross-run coverage tracking ("which endpoints and auth boundaries were actually inspected in this release?") and true systemic defect clustering across shared templates and dependencies.
- Increases `EvidenceStore` schema and query surface; retention, pruning and secret-redaction tests must cover both graphs consistently.
- Graph summaries sent to LLMs must remain strictly bounded and nonce-framed so large topologies do not blow up token budgets or widen prompt-injection risk.

## Status history

- 2026-12-31: Proposed as part of competitive leadership epic `netzzwergenwacht-cmm` (clean-room architectural inspiration from `ARTEX 0.7.3` dual-graph planner–worker model, extending ADRs 0055, 0056 and 0057).
