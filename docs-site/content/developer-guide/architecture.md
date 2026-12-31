+++
title = "Architecture"
description = "Collection, evidence, analysis, storage, single diagnostic authority, module map and workspace crates."
weight = 2
+++

NetzZwergenWacht separates measurement from evaluation, and evaluation from presentation. Every interface consumes the same engine and reads back stored verdicts instead of recomputing them at display time.

## Pipeline

```text
Target / Authorised probe file
  │
  ▼
1. Policy & Budget (TargetPolicy, ExecutionBudget, CancellationSignal)
  │
  ▼
2. Collection (src/collection/, src/discovery/, src/adapters/, src/probe/)
   └─ Explicit CollectorOutcome: Captured | Partial | Skipped | Unavailable | Failed
  │
  ▼
3. EvidenceSnapshot & EvidenceRef (raw http.body_text dropped before persistence)
  │
  ▼
4. Deterministic Analysis (src/analysis/ — 311 rules across Die Zwergenbrigade + ApplicationGraph)
   └─ Zero LLM dependencies
  │
  ├──► 5a. Optional Reasoning (src/intelligence/, src/investigation/, src/patrol/)
  │         └─ Rig 0.47.2 inside Rust policy/budget/nonce/evidence gates
  │
  ▼
6. Persistence & Application Service (src/evidence_store/, src/persistence.rs, src/application/)
   └─ Turso embedded DB (.nzw/evidence/evidence.db, SCHEMA_VERSION = 17)
   └─ Disposable JSONL crawl staging (.staging/, 64-page batches, 24h TTL)
  │
  ▼
7. Presentation (CLI nzw, Zwergenleitstand TUI, nzw-desktop Dioxus, nzw mcp)
```

## Module map (`src/`)

| Module | Responsibility |
| --- | --- |
| `src/brigade.rs` | Central registry of *Die Zwergenbrigade* (display names, roles, evidence levels) |
| `src/collection/` | Built-in HTTP, TLS, DoH CAA and origin soft-404 probe collectors |
| `src/discovery/` | Same-origin crawl scheduler, sampling, compact check encoding (`CACHE_RULES_VERSION = 3`) and staged recovery |
| `src/adapters/` | Bounded subprocess adapters for Chromium CDP, `axe-core`, Lighthouse, `vnu` and `testssl.sh`, plus `apply_restricted_environment` |
| `src/analysis/` | 311 deterministic rules grouped by dwarf competency and `ApplicationGraph` |
| `src/probe/` | Scoped, `GET`-only, no-redirect cross-identity access-control probes (`ADR 0051`) |
| `src/persistence.rs` | Report loading, symmetric `diff_reports` (`unverified_findings`) and verification contracts |
| `src/evidence_store/` | Turso-backed store (`SCHEMA_VERSION = 17`), atomic run writes, batched `page_validators` (`256`), cache & staging JSONL, content-addressed screenshots |
| `src/evidence_bundle.rs` | Deterministic stored-ZIP exporter (`export_bundle_atomic`) and offline verifier (`ADR 0059`) |
| `src/auth.rs`, `src/credentials.rs` | Non-secret `auth-profiles.toml` (`ADR 0064`), `CredentialScope` isolation and `command` resolution |
| `src/intelligence/` | Optional Rig `0.47.2` provider routing, strict `is_opencode_host`, `OPENCODE_GO` header wiring and `NonceEnvelope` (`ADR 0052`) |
| `src/investigation/` | 40-tool RAG catalogue (`ADR 0060`), typed intents & dual budgets (`ADR 0055`), L0–L3 ladder & approvals (`ADR 0056`), evidence gate (`ADR 0053`), lineage (`ADR 0057`), clean-room (`ADR 0063`) |
| `src/patrol/` | Recurring local patrols, `.nzw/memory` validation caps and shadow-mode operational lessons (`ADR 0062`) |
| `src/application/` | `LocalWorkbench` single diagnostic authority shared by CLI, MCP, TUI and desktop Workbench |
| `src/tui/` | `Zwergenleitstand` Ratatui terminal workbench (event reducer, lifecycle ordering, L3 approval modal) |
| `src/mcp/` | MCP JSON-RPC 2.0 stdio server (`ADR 0036`, `ADR 0050`) |
| `src/cli/` | Clap subcommand parsing and exit-code enforcement across all 16 commands |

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
- **Deterministic core:** `check`, `scan`, `batch`, `diff`, `verify`, `probe`, `evidence verify` and MCP inspection need no API key.
- **No arbitrary panics or `unsafe`:** `unsafe_code = "forbid"`, and `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `dbg_macro`, `clone_on_ref_ptr` and `allow_attributes` are denied in production code.
- **Idiomatic ownership:** avoid needless `.clone()` and runtime heap allocation (`redundant_clone`, `rc_buffer`, `str_to_string`, `or_fun_call` enabled).
- **Resource governance:** network, browser, subprocess and LLM operations honour explicit `ExecutionBudget` bounds, payload caps and `TargetPolicy` (with dial-time DNS pinning).
- **Standalone first (`ADR 0061`):** NZW operates without any external platform. External orchestrators invoke `nzw` one way via CLI/JSON, local MCP stdio or exported files — never via a shared database schema or callback credentials.

See [System guarantees](@/developer-guide/guarantees.md) for boundaries, [Status and roadmap](@/developer-guide/status-and-roadmap.md) for maturity and [ADR index](@/developer-guide/adrs.md) for decision records.
