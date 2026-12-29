# 0057. Probe lineage graph over immutable evidence snapshots

## Status

Accepted

## Context

`EvidenceSnapshot` is immutable once captured and authoritative (ADRs 0002, 0014, 0016 and ADR 0041's rule that stored verdicts are read back, never recomputed). That guarantees what a single acquisition measured, but it does not by itself answer the cross-acquisition question an operator or reviewer asks after an investigation or active probe session: *why was this page or request measured, what hypothesis triggered the follow-up, what did each step cost, who authorised an expanded scope, and which earlier observations support or contradict the final finding?*

Putting follow-up reasoning directly into the mutable analysis graph or letting an LLM write nodes labelled "fact" would mix measurements with model narrative. Conversely, recording only a flat chronological activity log cannot express branching hypotheses, superseded observations or multiple snapshots testing one intent.

## Decision

1. **A separate lineage graph in the `EvidenceStore`.** Persist the graph in dedicated relational tables alongside snapshots (for example `lineage_nodes` and `lineage_edges`, forward-migrated with `SCHEMA_VERSION` in the store). `EvidenceSnapshot` schemas are unchanged, and the graph never stores response bodies or credential values of its own — it references existing retained records by ID and hash.
2. **Typed node kinds with per-kind states.** Each node has `node_id`, `kind`, `state`, `origin`, `mission_id`, `created_at`, `updated_at` and `content_version`. Supported kinds and their allowed states are constrained in code and schema:
   - `mission_goal`: `open | met | abandoned` (goal closure requires linked evidence under ADR 0053's gate where applicable; `met` is set by code);
   - `acquisition_intent`: `proposed | authorised | running | satisfied | blocked | exhausted | rejected | cancelled` (mirrors ADR 0055);
   - `hypothesis`: mirrors `HypothesisStatus` (`proposed | supported | rejected | inconclusive`);
   - `operator_decision`: `approved | rejected` (immutable once recorded; corrections are new decisions);
   - external anchors (`snapshot`, `finding`, `probe_run`) reference retained store rows by ID and hash rather than copying their payloads; they have state `active` or `superseded` only through explicit `supersedes` edges.
3. **Typed, minimal edge vocabulary.** Only six edge types exist, each valid between specific source and target kinds (validated in Rust before insert):
   - `motivated_by` (`acquisition_intent | hypothesis` → `hypothesis | snapshot | finding` — why this step or hypothesis was proposed);
   - `produced` (`acquisition_intent` → `snapshot | probe_run` — written **only** by the executor after the evidence store commit succeeds, with the content hash);
   - `supports` / `refutes` (`hypothesis` → `snapshot | finding | probe_run` — derived from `EvidenceRef` lists after ADR 0053's gate, never from an unverified model claim);
   - `approved_by` (`acquisition_intent` → `operator_decision` — exact specification link under ADR 0056);
   - `supersedes` (`hypothesis | snapshot` → `hypothesis | snapshot` of the same kind — newer result replaces an older one for presentation while the earlier record and its provenance stay intact).
4. **Single writer authority.** Graph nodes and edges are written only by the orchestrator, executor and storage services through typed Rust functions. Tools exposed to the model can read bounded graph views (`lineage_overview`, `node_detail`) and propose intents or hypotheses, but cannot call a tool that inserts `snapshot`, `finding`, `produced` or `supports` rows. `content_version` increments on any state or edge-set change of a node; `supersedes` never deletes the earlier row.
5. **Reproducible offline and bounded for context.** Loading a saved investigation report with its mission lineage renders the chain of intent → acquisition → observation → hypothesis → decision offline from stored snapshots, with explicit "evidence unavailable" markers if a retained snapshot was later pruned (consistent with ADR 0021). For LLM prompts, large graphs are presented as a compact summary (counts, open hypotheses and top unresolved intents plus ID handles for detail queries); the summary is a prompt view, never a replacement for stored `EvidenceRef`s in records.

## First slice

- Store migration and contract tests enforce invalid states and invalid edge endpoints as errors (for example an `operator_decision` cannot be the target of `produced`), and reject a second `produced` link with a mismatched snapshot hash.
- End-to-end offline test runs a mock-provider investigation producing follow-up intents, snapshots and gated hypotheses plus one approved operator escalation: reloading the saved run offline reconstructs the full chain without network access, and an attempt by a mock model tool call to insert a `supports` edge is refused by tool binding.

## Consequences

- Every finding, probe outcome or rejected hypothesis can be audited back to specific immutable observations and explicit human or model proposals, strengthening technical acceptance and external QA reports (Phase II sections 6 and 13).
- Lineage storage adds modest row counts per mission (tens to hundreds of rows for typical investigations), well within local Turso capacity; retention follows the mission's stored run lifecycle.
- Because the model cannot write factual edges directly, new kinds of follow-up observation must map onto existing typed intents or extend the enum deliberately rather than improvising graph nodes.

## Status history

- 2026-12-29 (`netzzwergenwacht-yi2.6`): promoted to `Accepted` and implemented the typed lineage graph in `src/investigation/lineage.rs` (`LineageGraph`, `LineageNodeKind`, `LineageNodeState`, `LineageEdgeKind`, `LineageWriteAuthority`, `is_valid_state`, `is_valid_edge_endpoints`, `reconstruct_chain`, `compact_summary`) alongside forward `EvidenceStore` migration `MIGRATION_V12` (`SCHEMA_VERSION = 12`, creating `lineage_nodes` and `lineage_edges` without modifying `EvidenceSnapshot`). Enforces per-kind states, the six typed edge endpoint rules, executor-only hash-bound `produced` edges, immutable `OperatorDecision` nodes and model-write refusal. Live orchestrator/store write-through calls remain follow-up work once `evidence_store` query surfaces are added.
