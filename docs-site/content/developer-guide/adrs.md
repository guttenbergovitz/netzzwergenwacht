+++
title = "ADR index"
description = "Complete map of Architecture Decision Records (0001–0064) and their canonical status."
weight = 6
+++

Architectural decisions live in [`docs/adr/`](https://github.com/guttenbergovitz/netzzwergenwacht/tree/main/docs/adr). Accepted decision bodies are immutable; partial changes are recorded as `Accepted (Amended by NNNN)` with a trailing status history section. `tests/docs_consistency.rs` validates status vocabulary, uniqueness and cross-references.

## Core engine and agent boundary (`0001`–`0009`)

| ADR | Status | Decision |
| --- | --- | --- |
| [0001](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0001-rewrite-netzzwergenwacht-in-rust.md) | `Accepted (Amended by 0008, 0024, 0041)` | Rewrite NetzZwergenWacht in Rust |
| [0002](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0002-zwergenbrigade-domains-shared-document-and-evidence-levels.md) | `Accepted` | Zwergenbrigade domains, shared document observations and evidence levels |
| [0003](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0003-browser-and-external-tool-adapters.md) | `Accepted (Amended by 0037)` | Browser and external tool adapters |
| [0004](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0004-optional-intelligence-kommandant.md) | `Accepted (Amended by 0005, 0008, 0024)` | Optional intelligence layer (`KommandantZwerg`) |
| [0005](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0005-agentic-investigation-architecture.md) | `Accepted` | Agentic investigation architecture and Rig evaluation |
| [0006](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0006-browser-isolation-origin-scope-and-regression-semantics.md) | `Accepted` | Browser isolation, origin scope and regression semantics |
| [0007](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0007-autonomous-patrol-architecture.md) | `Accepted` | Autonomous web quality patrol architecture |
| [0008](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0008-rig-and-nzw-responsibility-boundary.md) | `Accepted` | Rig and NetzZwergenWacht responsibility boundary |
| [0009](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0009-patrol-persistence-and-sqlite-migration.md) | `Accepted` | Patrol persistence evaluation and SQLite migration path |

## Terminal workbench, measurement honesty and config (`0010`–`0025`)

| ADR | Status | Decision |
| --- | --- | --- |
| [0010](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0010-terminal-user-interface-and-presentation-architecture.md) | `Accepted (Amended by 0041, 0042)` | TUI and presentation architecture |
| [0011](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0011-diagnostic-event-model-and-event-transport.md) | `Accepted` | Diagnostic event model and event transport |
| [0012](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0012-tui-application-state-and-asynchronous-execution.md) | `Accepted` | TUI application state and asynchronous execution |
| [0013](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0013-investigation-workbench-information-architecture.md) | `Accepted` | Investigation workbench information architecture |
| [0014](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0014-evidence-presentation-and-epistemic-integrity.md) | `Accepted` | Evidence presentation and epistemic integrity |
| [0015](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0015-tui-visual-language-and-terminal-accessibility.md) | `Accepted` | TUI visual language and terminal accessibility |
| [0016](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0016-measurement-honesty-invariant.md) | `Accepted` | Measurement honesty invariant for observation producers |
| [0017](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0017-observation-availability-and-completeness.md) | `Accepted` | Observation availability, completeness and heuristic labelling |
| [0018](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0018-browser-interaction-safety-and-causal-attribution.md) | `Accepted` | Browser interaction safety and causal attribution |
| [0019](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0019-performance-measurement-methodology.md) | `Accepted` | Performance measurement methodology |
| [0020](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0020-external-diagnostic-dependencies-and-dns.md) | `Accepted` | External diagnostic dependencies and DNS acquisition |
| [0021](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0021-evidence-retention-and-lifecycle-integrity.md) | `Accepted` | Evidence retention and diagnostic lifecycle integrity |
| [0022](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0022-operational-configuration-and-resolution.md) | `Accepted` | Operational configuration and resolution |
| [0023](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0023-session-credentials-and-secret-management.md) | `Accepted` | Session credentials and secret management |
| [0024](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0024-provider-abstraction-and-interactive-model-routing.md) | `Accepted` | Provider abstraction and interactive model routing |
| [0025](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0025-developer-experience-and-operational-tooling.md) | `Accepted` | Developer experience and operational tooling |

## Crawl, evidence store and MCP (`0026`–`0040`)

| ADR | Status | Decision |
| --- | --- | --- |
| [0026](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0026-reconnaissance-first-investigation-architecture.md) | `Accepted` | Reconnaissance-first investigation architecture |
| [0027](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0027-concurrent-crawl-and-resource-scheduling.md) | `Accepted` | Concurrent crawl and resource scheduling |
| [0028](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0028-local-evidence-store-and-cache.md) | `Accepted (Amended by 0033)` | Local evidence store and cache |
| [0029](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0029-diagnostic-rule-execution-and-taxonomy.md) | `Accepted` | Diagnostic rule execution and taxonomy |
| [0030](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0030-application-wide-evidence-querying.md) | `Accepted` | Application-wide evidence querying |
| [0031](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0031-progressive-diagnostic-depth.md) | `Accepted` | Progressive diagnostic depth |
| [0032](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0032-evidence-store-technology.md) | `Accepted (Amended by 0033)` | Evidence store technology |
| [0033](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0033-turso-evidence-store.md) | `Accepted` | Turso Database as the embedded evidence store |
| [0034](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0034-event-timing-and-inp-measurement-methodology.md) | `Accepted` | Event timing and INP measurement methodology |
| [0035](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0035-site-integrity-indicators-and-user-agent-comparison-semantics.md) | `Accepted` | Site-integrity indicators and user-agent comparison semantics |
| [0036](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0036-mcp-server-surface-and-boundaries.md) | `Accepted` | MCP server surface and boundaries |
| [0037](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0037-unified-scan-orchestration-and-budget-governor.md) | `Accepted` | Unified scan orchestration and shared `ExecutionBudget` governor |
| [0038](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0038-incremental-revalidation-and-rendered-crawl-strategy.md) | `Accepted` | Versioned incremental revalidation and rendered crawl strategy |
| [0039](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0039-durable-audit-recovery-and-evidence.md) | `Accepted` | Durable audit recovery and evidence |
| [0040](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0040-opt-in-cross-origin-link-reachability-checks.md) | `Accepted` | Opt-in cross-origin link reachability checks |

## Business workbench and agent MCP API (`0041`–`0050`)

| ADR | Status | Decision |
| --- | --- | --- |
| [0041](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0041-dioxus-business-workbench-and-single-diagnostic-authority.md) | `Accepted` | Dioxus business workbench and single diagnostic authority |
| [0042](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0042-desktop-first-application-service-boundary.md) | `Accepted` | Desktop-first, web-capable application service boundary |
| [0043](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0043-managed-diagnostic-runtime.md) | `Proposed` | Managed diagnostic runtime for desktop distribution |
| [0044](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0044-workbench-visual-language.md) | `Accepted (Amended by 0047)` | Workbench visual language |
| [0045](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0045-workbench-export-of-a-recorded-run.md) | `Accepted` | Workbench export of a recorded run |
| [0046](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0046-thematic-grouping-of-findings.md) | `Accepted` | Thematic grouping of findings |
| [0047](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0047-workbench-charts-and-motion.md) | `Accepted` | Workbench charts and motion |
| [0048](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0048-business-summary-from-engine-facts.md) | `Accepted` | Business summary from engine facts |
| [0049](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0049-markdown-export-for-an-ai-agent.md) | `Accepted` | Markdown export of a run for an AI agent |
| [0050](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0050-mcp-agent-interface-over-the-workbench-service.md) | `Accepted` | MCP interface for agents over the Workbench service |

## Probes, agentic mechanics, standalone posture and auth (`0051`–`0064`)

| ADR | Status | Decision |
| --- | --- | --- |
| [0051](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0051-active-access-control-probes.md) | `Accepted` | Active cross-identity access-control probes (`nzw probe`) |
| [0052](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0052-nonce-framed-untrusted-model-input.md) | `Accepted` | Nonce-framed untrusted model input |
| [0053](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0053-deterministic-hypothesis-evidence-gate.md) | `Accepted` | Deterministic hypothesis evidence gate |
| [0054](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0054-evidence-version-bound-reports.md) | `Accepted` | Evidence-version-bound reports |
| [0055](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0055-typed-acquisition-intents-and-dual-budgets.md) | `Accepted` | Typed acquisition intents and dual budgets |
| [0056](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0056-escalation-ladder-loop-guards-and-approvals.md) | `Accepted` | Escalation ladder, loop guards and operator approvals |
| [0057](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0057-probe-lineage-graph-over-immutable-snapshots.md) | `Accepted` | Probe lineage graph over immutable evidence snapshots |
| [0058](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0058-active-probe-refusal-and-rate-limit-semantics.md) | `Superseded by 0051` | Active probe refusal, noise and rate-limit semantics |
| [0059](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0059-exportable-evidence-manifest-and-offline-verifier.md) | `Accepted` | Exportable evidence manifest and offline verifier |
| [0060](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0060-dynamic-tool-catalogue-and-rag-selection.md) | `Accepted` | Dynamic tool catalogue and RAG-based tool selection |
| [0061](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0061-standalone-tool-with-external-orchestrator-support.md) | `Accepted` | Standalone NZW tool with optional external orchestrator support |
| [0062](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0062-evidence-gated-operational-lessons-in-shadow-mode.md) | `Accepted` | Evidence-gated operational lessons in shadow mode |
| [0063](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0063-clean-room-verification-for-findings-and-probes.md) | `Accepted` | Clean-room verification for findings and probes |
| [0064](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0064-llm-provider-auth-and-keyring-storage.md) | `Proposed` | LLM provider authentication and OS keyring storage (non-secret profile CLI implemented; keyring and device flow pending) |
