+++
title = "Architecture"
description = "Collection, evidence, analysis, storage, single diagnostic authority and the interfaces over them."
weight = 1
+++

NetzZwergenWacht separates measurement from evaluation and evaluation from presentation. Every interface consumes the same engine and stored verdicts.

## Pipeline

1. **Collection** (`src/collection/`, `src/probe/`, `src/adapters/`) gathers typed observations over HTTP, TLS, optional DNS-over-HTTPS CAA, headless Chromium and external binaries (`axe-core`, Lighthouse, `vnu`, `testssl.sh`). Every collector reports an explicit `CollectorOutcome` (`Collected`, `Skipped`, `Unavailable`, or `Failed`).
2. **Evidence** (`EvidenceSnapshot` and `EvidenceRef`) is the single authoritative record for a capture. Analysers and offline queries read from it; nothing re-fetches the target behind the snapshot's back. Raw `http.body_text` is kept in memory for analysis and dropped from serialised JSON artefacts by default.
3. **Analysis** (`src/analysis/`) runs 298 registered deterministic rules across *Die Zwergenbrigade* and `ApplicationGraph`, with zero LLM dependencies.
4. **Optional reasoning** (`src/intelligence/`, `src/investigation/`, `src/patrol/`) runs `KommandantZwerg` and specialist consultations over the same snapshot using Rig `0.47.2` tool selection and code-enforced policy/budget gates. See [Agentic architecture](@/developer-guide/agentic-architecture.md).
5. **Storage & application service** (`src/evidence_store/`, `src/application.rs`, `src/patrol/memory.rs`) persists runs, findings, subresources and verdicts in the local evidence store (`.nzw/evidence/evidence.db`, Turso). Stored verdicts are read back, never recomputed on display.
6. **Presentation** runs over `application::LocalWorkbench` so CLI, `Zwergenleitstand` (Ratatui), desktop Workbench (Dioxus) and MCP stay equivalent.

## Workspace crates

| Crate | Purpose | `wasm32` |
| --- | --- | --- |
| `netzzwergenwacht` (root) | Engine library and `nzw` binary | No |
| `nzw-contracts` | Serialisable run lifecycle, verdicts, themes, findings and Workbench service contracts | Yes |
| `nzw-ui` | Shared Dioxus components, Guttenbergovitz theme and screens; links no engine or network code | Yes |
| `nzw-desktop` | Native desktop host (webview window + local service wiring) | No |

`nzw-desktop` is intentionally outside Cargo's default workspace members because building it requires platform webview libraries; check it explicitly with `task desktop:check`.

## Non-negotiable engineering invariants

- **Evidence first:** every finding traces to captured evidence (`EvidenceRef`). Missing, skipped, failed or unavailable measurements are distinct states and never collapse into `0`, `false` or `Passed`.
- **Deterministic core:** `check`, `scan`, `batch`, `diff`, `verify`, `probe` and MCP inspection need no API key.
- **No arbitrary panics or `unsafe`:** `unsafe_code = "forbid"`, and `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `clone_on_ref_ptr` and `allow_attributes` are denied in production code.
- **Resource governance:** network, browser, subprocess and LLM operations honour explicit `ExecutionBudget` bounds, payload caps and `TargetPolicy` (with DNS pinning at dial time).
- **Standalone first (ADR 0061):** NZW operates without any external platform. External orchestrators (such as Ravner) call `nzw` one way via CLI/JSON, local MCP stdio or exported files — never via a shared database schema or callback credentials.

For current implementation status and planned work, see [Status and roadmap](@/developer-guide/status-and-roadmap.md). For full design records, see the [ADR index](@/developer-guide/adrs.md).
