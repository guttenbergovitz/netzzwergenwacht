+++
title = "ADR index"
description = "Map of Architecture Decision Records (0001–0063) and their current status."
weight = 4
+++

Architectural decisions live in [`docs/adr/`](https://github.com/guttenbergovitz/netzzwergenwacht/tree/main/docs/adr). Accepted decision bodies are immutable; partial changes are recorded as `Accepted (Amended by NNNN)` with a trailing status history section. `tests/docs_consistency.rs` validates status grammar and numbering.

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
| 0011–0015 | `Accepted` | Diagnostic event model, TUI state, nine-view IA, epistemic integrity and terminal accessibility |
| 0016–0021 | `Accepted` | Measurement honesty, availability/completeness, browser interaction safety, performance methodology, external deps/DNS and retention integrity |
| 0022–0025 | `Accepted` | Configuration resolution, session credentials, provider abstraction/model routing and developer tooling |

## Crawl, evidence store and MCP (`0026`–`0040`)

| ADR | Status | Decision |
| --- | --- | --- |
| 0026–0031 | `Accepted` (`0028` amended by `0033`) | Reconnaissance-first investigation, concurrent crawl, local evidence store/cache, rule taxonomy, app-wide queries and progressive depth |
| [0032](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0032-evidence-store-technology.md) | `Accepted (Amended by 0033)` | Evidence store durability and technology rules |
| [0033](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0033-turso-evidence-store.md) | `Accepted` | Turso Database as the embedded evidence store |
| 0034–0040 | `Accepted` | Event timing/INP methodology, site integrity indicators, MCP server boundaries, shared `ExecutionBudget` governor, incremental revalidation, durable recovery and opt-in cross-origin link checks |

## Business workbench and agent MCP API (`0041`–`0050`)

| ADR | Status | Decision |
| --- | --- | --- |
| [0041](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0041-dioxus-business-workbench-and-single-diagnostic-authority.md) | `Accepted` | Dioxus business workbench and single diagnostic authority |
| [0042](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0042-desktop-first-application-service-boundary.md) | `Accepted` | Desktop-first, web-capable application service boundary |
| [0043](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0043-managed-diagnostic-runtime.md) | `Proposed` | Managed diagnostic runtime for desktop distribution |
| 0044–0049 | `Accepted` (`0044` amended by `0047`) | Visual language, run export, thematic grouping, charts/motion, business summary from engine facts and Markdown export for AI agents |
| [0050](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0050-mcp-agent-interface-over-the-workbench-service.md) | `Accepted` | MCP interface for agents over the Workbench service |

## Probes, agentic mechanics, standalone posture and feedback (`0051`–`0063`)

| ADR | Status | Decision |
| --- | --- | --- |
| [0051](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0051-active-access-control-probes.md) | `Accepted` | Active cross-identity access-control probes (`nzw probe`) |
| [0052](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0052-nonce-framed-untrusted-model-input.md) | `Accepted` | Nonce-framed untrusted model input |
| [0053](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0053-deterministic-hypothesis-evidence-gate.md) | `Accepted` | Deterministic hypothesis evidence gate |
| [0054](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0054-evidence-version-bound-reports.md) | `Proposed` | Evidence-version-bound reports |
| [0055](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0055-typed-acquisition-intents-and-dual-budgets.md) | `Accepted` | Typed acquisition intents and dual budgets |
| [0056](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0056-escalation-ladder-loop-guards-and-approvals.md) | `Accepted` | Escalation ladder, loop guards and operator approvals |
| [0057](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0057-probe-lineage-graph-over-immutable-snapshots.md) | `Proposed` | Probe lineage graph over immutable evidence snapshots |
| [0058](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0058-active-probe-refusal-and-rate-limit-semantics.md) | `Superseded by 0051` | Active probe refusal, noise and rate-limit semantics (reconciled into 0051) |
| [0059](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0059-exportable-evidence-manifest-and-offline-verifier.md) | `Proposed` | Exportable evidence manifest and offline verifier |
| [0060](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0060-dynamic-tool-catalogue-and-rag-selection.md) | `Accepted` | Dynamic tool catalogue and RAG-based tool selection |
| [0061](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0061-standalone-tool-with-external-orchestrator-support.md) | `Accepted` | Standalone NZW tool with optional external orchestrator support |
| [0062](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0062-evidence-gated-operational-lessons-in-shadow-mode.md) | `Accepted` | Evidence-gated operational lessons in shadow mode |
| [0063](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0063-clean-room-verification-for-findings-and-probes.md) | `Proposed` | Clean-room verification for findings and probes |
