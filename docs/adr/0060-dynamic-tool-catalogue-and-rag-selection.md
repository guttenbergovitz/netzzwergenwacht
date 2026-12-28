# 0060. Dynamic tool catalogue and RAG-based tool selection

## Status

Proposed

## Context

NZW is designed to be a partially autonomous service-and-inspection brigade: `KommandantZwerg` coordinates specialist dwarfs over investigations, patrols, audits and fix verification. That mission needs a growing catalogue of diagnostic capabilities, not a fixed set of 23 offline evidence queries (`OFFLINE_QUERY_TOOLS` in `src/investigation/model.rs`) plus a handful of specialist wrappers.

Current code already standardises on `rig-core` 0.42: `src/investigation/tools.rs` and `src/investigation/followups.rs` implement `rig_core::tool::PortableTool`, and `src/intelligence/mod.rs` uses Rig's `CompletionClient`. `rig-core` 0.42 also provides Rig's native tool-retrieval primitives: `PortableToolEmbedding` (extending `PortableTool` with `embedding_docs()`, `context()` and `init(state, context)` to reconstruct a typed tool from retrieved context), `rig_core::embeddings::ToolSchema` and the `VectorStoreIndex` trait with `InMemoryVectorStore` / `InMemoryVectorStoreBuilder`.

ADR 0008 (`rig-and-nzw-responsibility-boundary`) explicitly assigns **tool selection** and typed tool schemas to Rig, while NetzZwergenWacht keeps `InvestigationScope`, `TargetPolicy`, `ExecutionBudget`/`BudgetLedger` and evidence integrity in Rust. Tool RAG therefore belongs inside the existing architecture, provided retrieval only *selects candidates* and never *grants authority*.

Two scaling hazards rule out simply listing a large catalogue directly in every prompt:
1. **Prompt bloat and attention dilution.** Serialised tool schemas for 60–200 instruments and queries can rival system instructions in token count, and static prompt bloat competes with evidence context.
2. **Prompt-cache invalidation.** Mutating the provider-visible `tools` schema array between turns breaks prompt-cache prefix reuse and makes token cost volatile.

ADR 0055 governs follow-up acquisition budgets and scheduler execution; ADR 0056 governs loop guards and Level 3 operator approvals. This ADR decides how tools are catalogued, retrieved via RAG and safely invoked across that brigade.

## Decision

1. **Expandable typed catalogue, not a frozen query list.** Maintain a central tool registry of `ToolDefinitionEntry` records covering NZW capabilities across families:
   - offline `EvidenceSnapshot` evidence queries (the existing offline query set, extended over time, for example with historical/observation comparison queries listed as deferred in `docs/roadmap.md`);
   - historical run diffing and regression comparison tools (`nzw diff` / `nzw compare` logic over stored runs);
   - statistical and measurement-series tools (distributions, outliers, repeated-run series per ADR 0019);
   - patrol memory and waiver *inspection* tools (read-only views of `ApplicationMemory` and waivers; model can never write or lift a waiver);
   - bounded instrument-backed inspection and acquisition tools (HTTP re-checks, CDP render traces, `axe`, Lighthouse, `testssl.sh`, `vnu`, bounded crawl/sample expansions);
   - Level 3 proposal tools (active probe or mutating journey proposals, which return an `ApprovalRequest` under ADR 0056 rather than executing).

   Each `ToolDefinitionEntry` carries: a typed `ToolId` newtype (validated non-empty ASCII constructor following the `RuleId` pattern), `name`, owning domain (`DwarfId` or domain tag), short summary, curated static `embedding_docs` (purpose, symptoms/use cases, domain keywords — NZW-authored documentation only, never target page text), JSON parameter schema (`portable_tool_definition` / `schemars`), `CostClass`, `safety_tier` (mapping to the L0–L3 rungs in ADR 0056), `required_instruments` (for example `"chromium"`, `"node"`, `"axe"`, `"lighthouse"`, `"testssl.sh"`, `"vnu"`), `requires_network: bool` and `schema_version`.
2. **Tools implement Rig `PortableToolEmbedding`, with trusted state injected by code.** Catalogue tools implement `PortableToolEmbedding` with:
   - `embedding_docs()` returning the curated static documents above;
   - `context()` returning only non-sensitive serialisable reconstruction metadata (`ToolId`, `schema_version`) — never scope, credentials, policies or snapshots;
   - `init(state, context)` taking `state: Arc<ToolRunContext>` **constructed by the orchestrator in Rust**, where `ToolRunContext` holds the authorised `AuditTarget`/scope, `TargetPolicy`, `BudgetLedger` handle, `EvidenceStore`/snapshot handle, cancellation token and approved `OperatorDecision` references. Reconstructed tools execute their own typed `PortableTool::call` logic against `ToolRunContext`, so retrieved vector-store documents can never inject scope, budgets or credentials.
3. **Rig-native RAG index with deterministic offline fallback.** Retrieval uses `PortableToolEmbedding` + `ToolSchema` indexed through a `VectorStoreIndex` implementation (Rig's `InMemoryVectorStore` built via `InMemoryVectorStoreBuilder`, querying via `top_n` / `VectorSearchRequest` with metadata filters for domain or `safety_tier`). Embeddings are computed once per `(hash(embedding_docs), embedder_model_id)` and cached; re-indexing happens only when catalogue version, instrument availability fingerprint or policy profile changes.
   - Embedder routing: use a configured embedding model when the operator has configured one (local Ollama via existing Rig clients is the default choice for privacy; a hosted embedding model is used only if explicitly configured for embeddings, and only static NZW tool docs are ever embedded). When no embedding model is configured — or in deterministic tests — use a pure-Rust deterministic feature-hashing (token n-gram hashing with cosine similarity) embedder over `embedding_docs` and summaries so RAG works with zero API keys and zero network.
   - Embedder failure handling: if a configured embedder times out or errors (short per-call budget), `SearchTools` falls back to deterministic feature-hash ranking over the same catalogue and returns `fallback_ranking: true` in its response, so discovery never halts an investigation.
4. **Stable provider-facing tool set: `SearchTools`, `DescribeTool`, `InvokeTool`.** To preserve provider prompt-cache prefixes, the provider-visible tool list stays fixed across turns and contains the small core offline/lineage reads plus three dispatcher tools:
   - `SearchTools { query, domain?, safety_tier?, top_k?, include_schemas? }` runs the RAG index (`top_k` default 5, hard cap 10) and returns compact tool cards: `tool_id`, summary, `cost_class`, `safety_tier`, `available_now: bool` and `unavailable_reason` when blocked (`instrument_missing` naming the missing binary, `outside_network_policy`, or `level_3_requires_approval`), plus `fallback_ranking` when applicable. Searching the full catalogue (with `available_now` and reasons shown honestly) lets the brigade discover tools it can unlock by requesting an instrument, budget or approval rather than pretending unavailable tools do not exist. Setting `include_schemas` or calling `DescribeTool { tool_id }` returns the exact parameter JSON schema for the chosen `ToolId` so the model never has to guess argument shapes.
   - `InvokeTool { tool_id, arguments }` is the single execution entry point for catalogue tools:
     1. Resolve `tool_id` in the registry — an unknown ID returns a typed `unknown_tool` error (never fuzzy-matching to a different tool) and increments an `unknown_tool_calls` diagnostic counter.
     2. Reconstruct the typed tool via `PortableToolEmbedding::init` passing the orchestrator's `ToolRunContext` and deserialise `arguments` into the tool's concrete `Args` type (strict serde, unknown fields rejected by schema/types before any side effect).
     3. Run the **NZW policy and budget gate in Rust** per ADR 0008 before calling `call()`: `TargetPolicy` and mission scope on every target URL/origin, instrument availability, `ExecutionBudget`/`BudgetLedger` (remaining wall time, tool-call cap, LLM token budget, payload caps), `JourneySafetyPolicy` for interactions, and ADR 0056's exact specification-hash approval for Level 3 (`OperatorDecision` must exist and match). Tool arguments proposing acquisition work covered by ADR 0055 execute through or reserve budget from the same follow-up acquisition governor — retrieval never creates an unbudgeted network side channel.
     4. Apply ADR 0056 loop guards on `(tool_id, canonical arguments hash)` and frame returned application content with ADR 0052's nonce envelope and byte cap.
5. **Budget and lineage integration.** Every execution writes a `ToolInvocationRecord` (extended with optional serde-default fields `via_search: bool` and `retrieved_rank: Option<u16>` when invoked after a `SearchTools` result) and, where the tool produces evidence, links its `EvidenceRef`s into the ADR 0057 lineage graph. Rejections at the policy gate are recorded as structured refusals in run diagnostics without marking a tool failure loop unless the model repeats the identical refused call (then ADR 0056's failure/loop logic applies).
6. **Retrieval quality is measured, not assumed.** Per-run diagnostics record: number of `SearchTools` calls, returned `ToolId`s and scores, fraction of `InvokeTool` calls using a `tool_id` returned by an earlier `SearchTools` call, `unknown_tool` attempts and policy-refused invocations. These metrics feed evaluation runs (shadow/offline comparison) before claiming retrieval improves mission outcomes.

## First slice

- Registry and RAG unit tests run **offline with zero API keys** using the deterministic feature-hash embedder (and/or a mock `VectorStoreIndex` with fixed embeddings) over an initial catalogue of at least 40 real curated tools spanning at least four tool families: a security-focused natural-language query retrieves security posture/TLS/header tools in top-K, and `include_schemas` returns valid parameter JSON schemas matching the typed `Args`.
- Trusted-context security test: store a vector document whose `context` JSON carries forged scope/budget-looking fields, reconstruct via `InvokeTool`, and assert the reconstructed tool's `ToolRunContext` is strictly the orchestrator's `state` (forged fields ignored or rejected by typed deserialisation).
- Policy-bypass tests: even when `SearchTools` ranks an out-of-scope or Level 3 tool first (e.g. seeded by an adversarial query), `InvokeTool` refuses execution (no network/subprocess side effect in mock backend) or emits only an `ApprovalRequest` for Level 3. Unknown `tool_id` never dispatches.
- Prompt-cache stability test: the provider-visible tool definition array is byte-for-byte identical across turns before and after `SearchTools` and `DescribeTool` calls.

## Consequences

- The brigade's tool catalogue can grow from dozens to hundreds of specialised diagnostics and instruments without pushing every JSON schema into every prompt, and tool discovery works offline without mandatory external embedding calls.
- Indirect invocation through `InvokeTool` adds one extra tool round-trip when a model discovers a tool (`SearchTools` → `DescribeTool` → `InvokeTool`) compared with a directly bound schema, and generic `arguments: Value` at the provider schema level gives less type guidance per parameter — mitigated by `DescribeTool` returning exact schemas and by keeping a small high-frequency core tool set directly bound.
- Pure-Rust feature-hash fallback embeddings are weaker semantically than a neural embedding model on paraphrased natural-language queries; curated `embedding_docs` with explicit symptom vocabulary and honest retrieval telemetry mitigate and measure this gap.
- Two-step gating (availability metadata in `SearchTools`, hard enforcement in `InvokeTool`) means prompt injection cannot widen permissions through retrieval: vector similarity influences only what appears in candidate cards, never what code executes.
