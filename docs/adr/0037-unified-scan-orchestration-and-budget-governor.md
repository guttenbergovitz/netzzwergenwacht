# 0037. Unified Scan Orchestration and Shared ExecutionBudget Governor

## Status

Accepted

## Context

Previously, `nzw scan <url>` required explicit opt-in flags (`--auto-instruments`, `--reuse-cache`) to enable conditional HTTP revalidation and optional diagnostic adapters (`browser`, `testssl.sh`), while post-crawl phases (`sample_browser_on_crawl`, `testssl.sh`, `check_external_links`) each received fresh copies of `ExecutionBudget` instead of sharing a single end-to-end deadline. In addition, the CLI, Ratatui TUI, MCP server, and a future Dioxus desktop client must share the same diagnostic engine and `EvidenceStore` query contracts without duplicating orchestration logic in presentation layers.

## Decision

1. Make `nzw scan <url>` frictionless by default: enable conditional cache revalidation and deterministic instrument selection (`probe_runtime_capabilities` + `select_diagnostic_instruments`) out of the box, retaining `--no-cache` and `--no-auto-instruments` opt-outs (alongside backwards-compatible `--reuse-cache` and `--auto-instruments` flags).
2. Govern all phases of `check` and `scan` under a single shared `Instant` and `remaining_audit_budget` ceiling so no downstream phase silently exceeds `ExecutionBudget::audit_timeout`.
3. Keep all diagnostic orchestration, resource intelligence, and `EvidenceStore` queries inside library modules (`discovery`, `analysis`, `adapters`, `evidence_store`) so CLI, TUI, MCP, and future GUI frontends consume identical contracts.

## Consequences

- First-time users get comprehensive, capability-aware domain audits from a single `nzw scan <url>` invocation without manual collector wiring.
- Total wall-clock execution stays strictly bounded under `ExecutionBudget`; when an early phase consumes the budget, later optional phases are explicitly skipped rather than running unguarded.
- Presentation layers remain thin adapters over shared Rust types.
