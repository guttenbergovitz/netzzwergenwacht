+++
title = "Status and roadmap"
description = "Honest overview of what is implemented today, what is alpha or partial, what has been benchmarked and what remains planned."
weight = 5
+++

NetzZwergenWacht is in **pre-release (`0.5.0-alpha.1`)**. Its deterministic engine, evidence store, CLI, TUI and MCP server are established, synthetic fixture and crawl-scale benchmarks are published, and **empirical validation against a corpus of real production websites has not yet been carried out**.

## Maturity matrix

| Area | Status | Notes |
| --- | --- | --- |
| Deterministic HTTP/TLS/browser collection & **323 rules** | Implemented | `CollectorOutcome` taxonomy, dial-time DNS pinning, `Set-Cookie` redaction, body stripping, `such.meta.title_length` split + 24 SquirrelScan parity rules (`CACHE_RULES_VERSION = 10`), BCP-47 `a11y.doc.lang` validation, `site.ax.markdown_response` probe, unconfirmed soft-404 yields `Unavailable` |
| Remediation verification & visual pixel diff | Implemented | Executable `nzw verify --baseline <REPORT> <URL> [--rule <ID>] [--baseline-run-id <ID> --current-run-id <ID>]`, production `apply_verification_outcome` -> `finding_lifecycle`, pure-Rust `png` `VisualPixelDiff` (`changed_pixels`, `changed_ratio_bps`, `changed_bbox`), unified HTML `Finding Lifecycle Sign-off` + `Visual Screenshot Diff` report |
| Same-origin crawl & `EvidenceStore` (`SCHEMA_VERSION = 17`) | Implemented | Concurrent scheduler, shared subresource fetch, disposable JSONL staging (`64`-page batches, 24h TTL, unique run ID, corrupt interior line rejection), batched `page_validators` (`256`), live `AssetGraph` write-through (`MIGRATION_V16`), `finding_lifecycle` (`MIGRATION_V15`), `LineageGraph` persistence (`MIGRATION_V12`), content-addressed screenshots (`MIGRATION_V17`), `1,490 MiB` Peak RSS at 10k synthetic pages |
| Symmetric comparison (`diff` / `verify`) | Implemented | Both sides check `evaluated_rules`; missing/skipped rules and removed pages yield `unverified_findings`; `nzw diff` exits `2` on cancelled/uncollected runs and `3` when `unverified_count > 0` |
| CLI (16 subcommands) | Implemented | 11 output formats (`text`, `json`, `markdown`, `html`, `sarif`, `junit`, `github`, `llm`, `sitemap`, `llms`, `handoff`), documented exit codes, `nzw evidence verify`, `nzw auth`, `Unique issues` clustered scan summaries |
| `Zwergenleitstand` terminal workbench (`nzw tui`) | Implemented | Live streaming, lifecycle-first verdict ordering, reset clears regression state, pre-validation before state clear, offline `--report`/`--history`, L3 approval modal (`A`), HTML export |
| MCP server (`nzw mcp`) | Implemented | `nzw_run_context`, `nzw_issues`, `nzw_finding`, `nzw_recheck`, `nzw_compare`, `nzw_list_lifecycles`, `nzw_claim_finding`, legacy ADR 0036 tools, resources and prompts over `LocalWorkbench` (`ADR 0050`) |
| Active access-control probes (`nzw probe`) | Implemented | Explicit TOML scope, `GET`-only, no redirects, `NZW_PROBE_*` credentials, rate-limit/WAF abort as `INCONCLUSIVE` (`ADR 0051`) |
| Instrument egress & sandbox hardening | Partial | `testssl.sh --ip`, Lighthouse `*.corp` + background-networking flags, `nzw doctor` warning on `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=1`, non-blocking Docker Compose sandbox smoke probe. **Open:** DNS-pinning egress proxy for `axe-core` and Lighthouse subresources |
| Agentic core (`ADRs 0052–0057, 0059–0060, 0062–0063`) | Implemented (core API) | Nonce framing, hypothesis evidence gate, version-bound reports, typed intents & dual budgets, L0–L3 ladder & SHA-256 approvals, lineage graph, stored-ZIP verifier, 40-tool Rig `0.47.2` RAG + `[embedder]` config, shadow-mode lessons and clean-room verification |
| Provider auth (`ADR 0064`) | Partial | Non-secret `auth-profiles.toml` (`0o600`), `nzw auth login/list/switch/logout`, `--method command`, `RigCompletionProvider::from_auth_profile`, strict `is_opencode_host` + `OPENCODE_GO` header. **Open:** OS keyring backend, `nzw doctor` keyring check, optional RFC 8628 device flow |
| Interactive browser probe opt-in | Implemented | `NZW_ALLOW_INTERACTIVE_PROBES=1` off by default for passive audits; explicit opt-in helper preserves allow-listed env overrides across `apply_restricted_environment` |
| Desktop Workbench (`nzw-desktop`) | Early alpha | Milestone 1 demonstration on macOS; unverified on Linux and Windows; cannot launch `investigate`/`patrol` |
| Competitive architecture slices (`ADRs 0065–0067`, `Proposed`) | First slices | `AssetGraph` + live `scan` write-through, `LineageGraph` persistence + live `investigate` write-through, bounded concurrent `PlannerWorkerCoordinator` wired into live `LoopAcquisition` with wake-fingerprint deduplication and nonce-framed `asset_overview`/`coverage_gaps` (`ADR 0065`); `RemediationHandoff` + `finding_lifecycle` + `--format handoff` + `nzw_list_lifecycles` + `nzw_claim_finding` (`ADR 0066`); optional read-only source-repository correlation wired via `--source-repo` on `nzw check|report --format handoff` (`ADR 0067`) |
| Synthetic benchmarks | Published | Three-way 15-scenario fixture benchmark (`nzw` vs `SquirrelScan 0.0.199` vs `SiteOne Crawler 2.5.1`, denominators noted) and 100/1k/10k crawl scale benchmarks. See [Benchmarks and evaluation](@/developer-guide/benchmarks-and-evaluation.md) |
| Real-world validation corpus | Not attempted | No published precision, recall or false-positive study on live production applications yet |

## Direction and next priorities

1. **Empirical pilot on real applications:** measure real false-positive rates and agency-handoff time savings before expanding heuristics.
2. **Finish `ADR 0064` (`nzw auth`):** integrate OS keyring storage (reviewed with `task deny` and `task machete`), report keyring availability in `nzw doctor`, and evaluate optional RFC 8628 device flow.
3. **Close remaining subprocess egress limits:** evaluate a DNS-pinning egress proxy for `axe-core` and Lighthouse subresources under `PublicOnly`.
4. **Live UI/store wiring:** stale-narrative badges (`ADR 0054`), full lineage write-through (`ADR 0057`), CLI/Workbench evidence bundle export (`ADR 0059`), live mid-run L3 steering hook (`ADR 0056`) and evidence-linked screenshots.
5. **Supply-chain & CI hardening:** pin Dockerfile base images and GitHub Actions dependencies; confirm Chromium sandbox behaviour inside Compose.

## Deliberate non-goals

Per [ADR 0061](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0061-standalone-tool-with-external-orchestrator-support.md), NetzZwergenWacht will not grow into:

- A multi-tenant hosted SaaS platform with remote user auth, RBAC, central scheduling or alert routing.
- An offensive exploitation framework, MITM proxy or arbitrary shell runner.
- An autonomous system that rewrites its own prompts or modifies deterministic verdicts.
