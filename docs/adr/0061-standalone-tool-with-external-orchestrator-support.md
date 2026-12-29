# 0061. Standalone NZW tool with optional external orchestrator support

## Status

Accepted

## Context

NetzZwergenWacht and Ravner (an external attack-surface management platform) overlap today in surface security checks (security headers, CSP, cookies and TLS) but solve different problems:

- Ravner works **broadly and continuously**: discovery, ports and templates, uptime monitoring, platform scheduling, role-based access control, central store and alert workflows.
- NZW works **deeply and episodically**: rendered DOM and runtime observations, accessibility geometry and `axe`, laboratory Core Web Vitals, content and visual integrity, evidence-traceable findings, and honest verification of fixes (`recheck`/`verify`).

The existing roadmap risked duplicating Ravner's platform inside NZW: Phase II P3 named scheduled execution, synthetic monitoring and regression alerts, while Phase III Milestone 4 named a remote Axum web service with authentication and a central store. At the same time, NZW already has useful local single-operator modes (`check`, `scan`, `patrol` with local memory, `investigate`, `verify`, `recheck`) that do not depend on a platform.

The product owner has decided the strategic direction: **NZW is a standalone tool that can also be invoked optionally by Ravner as episodic "heavy artillery" when a deep audit is needed once in a while.** This ADR fixes what that means for scope, interfaces and result ingestion.

## Decision

1. **NZW stays a standalone product.** `nzw` remains a self-contained binary with its CLI, Ratatui TUI (`nzw tui`), desktop Workbench and local MCP server (`nzw mcp`). Nothing in NZW's engine, build or tests requires Ravner to exist, run or be reachable. The deterministic core still runs with zero LLM dependencies and API keys. Local single-operator modes — including `check`, `scan`, episodic `patrol` with local institutional memory, `investigate`, `probe` (explicit authorisation only) and `verify`/`recheck` — remain part of NZW.
2. **External orchestrators are optional callers, never embedded dependencies.** Ravner (or another caller) may invoke NZW episodically as deep-audit support through loose process or protocol boundaries only:
   - non-interactive CLI commands with machine-readable JSON output and documented exit codes (`0` passed, `1` findings, `3` insufficient evidence, `2` execution/input error, reconciled with the exit-code contract work in Beads); or
   - the local MCP server over stdio (`nzw mcp`, under its fixed startup `evidence-dir` and `allow-private` policy); and/or
   - file handoff of the exported report and, once implemented under ADR 0059, the self-describing evidence bundle with SHA-256 manifest and offline `nzw evidence verify`.
   NZW never calls back into Ravner and holds no credentials for Ravner. Communication uses no shared database schema and no Go/Rust crate linkage between the two products.
3. **Explicit invocation contract from an orchestrator.** When Ravner commissions a deep audit, the invocation explicitly names: target URL, `TargetPolicy` (private/loopback targets allowed only through explicit operator-configured policy, never inferred silently from repository config or target files), resource and time budgets (`max_pages`, depth, timeout), instruments and mode. A call commissioned as an audit (`check`/`scan`/`investigate`) never starts an active probe (`nzw probe` runs only when a separate, explicitly authorised probe file is supplied, per ADR 0051).
4. **Result semantics survive import.** An orchestrator importing NZW results must preserve NZW's evidence states rather than collapsing them to "no findings = clean":
   - domain or overall `Insufficient evidence`, `Not evaluated` and `Execution error` are ingested as *inconclusive/unverified coverage states*, never as passing/clean findings and never as evidence that prior defects are resolved;
   - fix recheck results (`gone`/`resolved`, `still_there`/`persistent`, `new`, `not_established`/`unverified`) map one-to-one, so `not_established` is never imported as fixed;
   - finding comparison across episodic invocations uses NZW's stable finding fingerprint plus rule ID and version context, and runs whose rule catalogue, instrument set, methodology or scope differ are marked non-comparable (consistent with Phase II section 9 and `RunComparisonView::NotComparable`) rather than reported as mass `new`/`resolved` changes;
   - imported text and excerpts from audited applications remain untrusted data on the Ravner side (orchestrator import paths must treat strings as data and never execute or evaluate them as instructions).
5. **Re-scoped non-goals on NZW's roadmap.** Two items previously on the NZW roadmap move to the external orchestrator's responsibility rather than NZW core:
   - **Platform scheduling, alert pipelines and multi-tenant monitoring** (replacing broad "scheduled execution, synthetic monitoring, regression alerts" wording in Phase II P3): orchestration cadence and paging/alerting belong to Ravner or another scheduler. NZW retains release-aware baselines, episodic local patrol comparisons, longitudinal run trends and exportable evidence packages.
   - **Multi-tenant remote web control plane** (Phase III Milestone 4's remote Axum service with authentication, RBAC and central store): removed from NZW core roadmap scope. The local `LocalWorkbench` application-service boundary (ADRs 0041–0043) stays unchanged — it serves local CLI, TUI, desktop and MCP without implying a hosted multi-tenant service.

## First slice

Documentation-only slice in this change: record ADR 0061, update `docs/product/vision-and-strategy.md` with the standalone-plus-optional-invocation boundary and update `docs/roadmap.md` P3 and Milestone 4 wording to match.

Implementation follow-ups (tracked separately in Beads before any Ravner-to-NZW integration is declared ready):
- A documented machine-invocation and import guide (`docs-site`) with an exact mapping table from NZW verdicts/recheck states to orchestrator import states (using only states listed in decision rule 4) and an integration contract test loading a real `nzw scan --format json` report through that mapping.
- Stable fingerprint and rule-version presence check on exported findings needed by an external importer to avoid false `new`/`resolved` pairs across versions (linking to the fingerprint-comparability items already tracked from the external audit).

## Consequences

- NZW avoids spending effort rebuilding RBAC, central orchestration, alert routing and multi-tenant web infrastructure that Ravner already provides, while remaining a fully usable standalone tool for an engineer or local CI job.
- Deep episodic audits from Ravner get honest black-box quality, accessibility and fix-verification evidence rather than another port-scanning signal.
- Because integration is by process/MCP/file contracts and not shared state, Ravner and NZW can release independently.
- Any external importer must implement the non-clean semantics of `InsufficientEvidence`/`unverified` deliberately; NZW cannot by itself prevent a poorly written importer from misreading findings. The versioned JSON schema, exit codes and `nzw evidence verify` (ADR 0059) are the mechanisms NZW provides to make honest import easy and verifiable.
