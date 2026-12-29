# 0008. Rig and NetzZwergenWacht Responsibility Boundary

## Status

Accepted

## Context

`rig-core` (v0.42.0) provides provider-agnostic LLM completions, typed `PortableTool` / `Tool` definitions, and multi-turn agentic reasoning primitives. Without an explicit boundary, agent frameworks tend to absorb security policy, budget enforcement, or authoritative finding state.

## Decision

Partition responsibilities strictly between `rig-core` and NetzZwergenWacht (`nzw`):

### Responsibilities Owned by Rig
- Provider abstraction and chat-completion transport.
- Typed diagnostic tool schemas (`PortableTool`) exposed to `KommandantZwerg` and specialist dwarfs.
- Multi-turn hypothesis formulation, tool selection, and structured reasoning outputs.

### Responsibilities Owned by NetzZwergenWacht
- Application identity (`ApplicationId`), `Origin`, and `InvestigationScope` enforcement.
- `TargetPolicy` (SSRF protection, private/loopback IP blocking, browser/subresource egress rules).
- `ExecutionBudget` and `BudgetLedger` enforcement outside the LLM (tool call caps, LLM turn caps, wall-clock deadlines, payload caps).
- Evidence integrity (`Measurement<T>`, `CollectorOutcome<T>`, `EvidenceRef`, `FindingFingerprint`).
- Institutional `ApplicationMemory`, historical comparability, `PolicyConfig` gates, and versioned `PatrolReport` / `AuditReport` contracts.

Prompts are guidance, not security boundaries. Every tool invocation and scope check is enforced in Rust before any network or subprocess action occurs.

## Consequences

- Model outputs cannot expand target scope, bypass `TargetPolicy`, or fabricate passing measurements.
- `DiagnosticBackend` and `LlmProvider` remain testable with deterministic mock providers while `rig-core` `PortableTool` schemas stay identical to production tool definitions.

## Status history

- Recorded responsibility split in current code: Rig provides provider transport, `PortableTool` schemas and embedding traits, while the NZW orchestrator owns multi-turn investigation, hypothesis reasoning and tool execution loops in `src/investigation/` over `DiagnosticBackend` (Rig `AgentBuilder` loop is not the investigation orchestrator). Dynamic tool retrieval via Rig embedding traits is specified in ADR 0060 (`Proposed`, not yet implemented).
- 2026-12-29 (`netzzwergenwacht-yi2.14`): the ADR 0060 first slice is now implemented and ADR 0060 is `Accepted` (superseding the earlier Status history note that called ADR 0060 unimplemented). Partition confirmed in code: Rig supplies `PortableTool`/`PortableToolEmbedding`, `EmbeddingModel`, `ToolSchema` and `InMemoryVectorStore`/`InMemoryVectorIndex` (`VectorStoreIndex`); NZW's `ToolCatalogue` owns retrieval orchestration (query construction, metadata filters plus post-filter checks, deterministic sorting), the RAG shortlist in prompts, `SearchTools`/`DescribeTool`/`InvokeTool` dispatch and hard policy/budget/approval gates. Rig's blanket `VectorStoreIndex` `PortableTool` adapter is deliberately not exposed to the model so retrieval cannot bypass `InvokeTool` gates.
