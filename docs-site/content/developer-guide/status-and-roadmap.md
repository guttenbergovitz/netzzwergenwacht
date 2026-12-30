+++
title = "Status and roadmap"
description = "Honest overview of what works today, what is alpha or unverified, and the direction ahead."
weight = 2
+++

NetzZwergenWacht is in **pre-release (`0.5.0-alpha.1`)**. Its deterministic auditing engine, evidence model and CLI/TUI/MCP surfaces are well developed, the first wave of bounded agentic mechanics is implemented on `develop`, and **empirical validation against a corpus of real applications has not been carried out yet**.

## Maturity matrix

| Area | Status | Notes |
| --- | --- | --- |
| Deterministic HTTP/TLS/browser collection & 298 rules | Implemented | `CollectorOutcome` taxonomy (`Unavailable` vs `Skipped` vs `Failed`), DNS pinning, `Set-Cookie` redaction and body stripping on persistence |
| Same-origin crawl & local `EvidenceStore` | Implemented | Concurrent crawl scheduler, shared subresource acquisition, coverage partition and Turso-backed `.nzw/evidence/evidence.db` |
| CLI (`check`, `batch`, `scan`, `diff`, `verify`, `report`, `doctor`, `validate`, `config`) | Implemented | 10 output formats (`text`, `json`, `markdown`, `html`, `sarif`, `junit`, `github`, `llm`, `sitemap`, `llms`) and documented exit codes |
| `Zwergenleitstand` terminal workbench (`nzw tui`) | Implemented | Live streaming, offline `--report`/`--history` exploration, 19 Evidence categories, source excerpts and HTML export |
| MCP server (`nzw mcp`) | Implemented | `nzw_run_context`, `nzw_issues`, `nzw_finding`, `nzw_recheck`, `nzw_compare`, resources and prompts over `LocalWorkbench` (ADR 0050) |
| Active access-control probes (`nzw probe`) | Implemented | Explicit TOML scope, `GET`-only, no redirects, `NZW_PROBE_*` credentials, rate-limit/WAF abort as `Inconclusive` (ADR 0051) |
| Agentic core (ADRs 0052, 0053, 0055, 0056, 0060) | Implemented (core API) | 128-bit per-run nonce framing, pure hypothesis evidence gate across all tools, 40-tool Rig `0.47.2` RAG catalogue, closed `AcquisitionRequest` intents, dual/deep budgets, quiet-mode wake fingerprint, loop guards and SHA-256 Level 3 approval API |
| Desktop workbench (`nzw-desktop`) | Early alpha | Milestone 1 demonstration on macOS; English-only summary, cannot launch `investigate`/`patrol`, unverified on Linux and Windows |
| Interactive Level 3 approval UI & per-intent steering | Implemented (modal over reports) | `Zwergenleitstand` modal (`A`) approves/rejects specs, logs attributed decisions and steers queued intents (ADR 0056); live mid-run steering awaits cooperative cancellation |
| Cooperative cancellation for `investigate` and `patrol` | Implemented | `run_investigation_cancellable` and `run_patrol_with_router_cancellable` stop promptly on `CancellationSignal`, cancel pending L3 approvals and leave patrol memory intact |
| Loopback HTTP embedder TOML/CLI config | Deferred | Engine API exists (ADR 0060); default runs use offline feature-hash ranking |
| Empirical validation corpus | Not attempted | No published precision, recall or false-positive benchmarks on real applications yet |
| Deep browser/telemetry extras | Deferred | Request initiator top stack frame, main-thread trace breakdowns, multi-state CMP consent matrix, media binary inspection, multi-engine browser coverage (INP/Event Timing, LoAF and JS heap/DOM runtime analysers are implemented in `src/analysis/performance/runtime.rs` and report `Unavailable` when snapshots omit those observations) |

## Direction and phased plan

Planned work keeps NetzZwergenWacht focused as a **standalone, evidence-first diagnostic tool** with optional one-way orchestrator integration ([ADR 0061](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0061-standalone-tool-with-external-orchestrator-support.md)). Items marked `Proposed` below are **not yet implemented**.

1. **Epistemic trust boundaries**
   - [ADR 0052](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0052-nonce-framed-untrusted-model-input.md) (`Accepted`, implemented): per-run 128-bit nonce framing, `boundary_spoof_attempts`, explicit byte-budget truncation flags and static specialist system prompts.
   - [ADR 0053](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0053-deterministic-hypothesis-evidence-gate.md) (`Accepted`, implemented): pure `EvidenceRequirement` gate (`ObservationPresence`, `BaselineContrast`, `NegativeControl`) covering both offline and non-offline tools before any hypothesis persists as `Supported` or `Rejected`.
   - Documentation truthfulness sweep aligning version literals, rule counts and capability tables.
2. **Operator control and cancellation**
   - Interactive Level 3 approval/rejection prompt and per-intent steering (pause, cancel, reprioritise) in `Zwergenleitstand` (building on ADR 0056).
   - Cooperative `CancellationSignal` for `investigate` and `patrol`.
   - Optional loopback-only HTTP embedder configuration in TOML and CLI (ADR 0060).
3. **Empirical validation**
   - Reproducible labelled corpus benchmark harness over `Zwergenprüfstand` with black-box prompts (no ground-truth leakage) and shadow-mode evaluation of agentic follow-up proposals before expanding rule heuristics.
4. **Lineage, versioning and external handoff (ADR 0061)**
   - [ADR 0057](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0057-probe-lineage-graph-over-immutable-snapshots.md) (`Accepted`, core & schema implemented): separate relational lineage graph / coverage ledger linking goals, intents, snapshots, hypotheses and operator decisions without mutating `EvidenceSnapshot`.
   - [ADR 0054](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0054-evidence-version-bound-reports.md) (`Accepted`, core implemented): `evidence_version` + SHA-256 `evidence_digest` and optimistic writes so stale AI narratives are labelled honestly without recomputing verdicts.
   - [ADR 0059](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0059-exportable-evidence-manifest-and-offline-verifier.md) (`Accepted`, core & CLI implemented): self-describing ZIP evidence bundles with `manifest.json` and offline `nzw evidence verify`.
   - External orchestrator invocation/import guide and contract test (ADR 0061; non-interactive commissioned profiles default `require_complete_coverage = true` so coverage gaps fail closed).
5. **Feedback loops and clean-room verification**
   - [ADR 0062](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0062-evidence-gated-operational-lessons-in-shadow-mode.md) (`Accepted`, core implemented): deterministic, single-origin operational lessons (`positive`, `negative`, `caution`) with `withdrawn_at` retraction and `off` / `shadow` / `inject` rollout (default `off`).
   - [ADR 0063](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0063-clean-room-verification-for-findings-and-probes.md) (`Accepted`, core implemented): two-stage verification — deterministic replay first (model-free), then an optional blind verification session stripped of finding metadata and bound to fresh controls.

## Deliberate non-goals

Per [ADR 0061](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0061-standalone-tool-with-external-orchestrator-support.md), NetzZwergenWacht will not grow into:

- A multi-tenant hosted SaaS platform with remote user auth, RBAC, central scheduling or alert routing pipelines.
- An offensive exploitation platform, MITM proxy or arbitrary shell runner.
- An autonomous system that rewrites its own prompts or modifies deterministic verdicts.
