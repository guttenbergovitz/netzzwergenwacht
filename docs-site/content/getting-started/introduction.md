+++
title = "Introduction"
description = "What NetzZwergenWacht is, why it exists, which problems it solves for each role, Die Zwergenbrigade, the verdict model and what it deliberately leaves out."
weight = 1
+++

NetzZwergenWacht is an evidence-driven external web quality and reliability auditing engine written in Rust. It observes a web application from the outside, evaluates those observations with deterministic rules and reports every finding with the evidence behind it.

A language model is optional. Collection, analysis, diffs, verification, CI gates and MCP inspection run with zero API keys. When you opt in to `KommandantZwerg`, agentic investigation and patrol synthesis reason over the same typed evidence snapshot without inventing measurements or overriding deterministic findings.

## Why it exists

Most teams audit web applications with a scatter of single-purpose scanners, ad-hoc browser checks and spreadsheets. Each tool has its own idea of what a "missing" measurement means: some print `0`, some drop the check silently and many turn a timeout or blocked probe into a passing score.

NetzZwergenWacht exists to answer one question honestly: **what can we actually observe about this web application from the outside, and what does that observation justify us saying?**

- Every finding traces back to captured evidence (`EvidenceRef`).
- A skipped, failed or unavailable measurement is never coerced into `0`, `false` or a pass.
- There is no synthetic 0-to-100 quality score that hides unmeasured gaps behind an average.
- Every interface — CLI, terminal workbench, desktop Workbench and MCP server — reads and writes through the same engine and evidence store.

## Problems by role

| Role | Common pain | What NetzZwergenWacht gives |
| --- | --- | --- |
| **Project owner / sponsor** | Vendor dashboards invent opaque scores; agency handoffs claim "all green" without naming what was never tested. | Explicit epistemic verdicts (`Passed`, `Failed`, `Insufficient evidence`, `Not evaluated`, `Execution error`, `Not applicable`, `Waived`), business summaries backed by engine facts and zero licence fees. |
| **Project manager / QA** | Fixes silently regress or go unverified; error pages, redirects and broken assets slip between releases. | Repeatable `nzw check`, `nzw scan`, `nzw diff` and `nzw verify` workflows with symmetric comparison: a finding whose rule could not run is marked `unverified`, never `resolved`. |
| **Developer** | Hard to reproduce what a scanner actually saw, or to feed exact evidence into a coding agent without copy-pasting screenshots. | Exact rule identifiers, `cargo`-style source excerpts, 10 output formats (`sarif`, `junit`, `github`, `markdown`, `json`, `html`, `llm`, `sitemap`, `llms`, `text`) and `nzw mcp` with `nzw_recheck`. |
| **Security / reliability engineer** | External tools resolve DNS twice, leak API keys to child processes, follow unintended redirects or silently pass under rate limiting. | `TargetPolicy` validation, dial-time DNS pinning, restricted subprocess env allow-lists, opt-in `GET`-only cross-identity probes (`nzw probe`) and offline verifiable evidence bundles (`nzw evidence verify`). |
| **AI coding agent** | Unstructured prose causes hallucinated fixes and premature "fixed!" claims. | Typed MCP tools (`nzw_run_context`, `nzw_issues`, `nzw_finding`, `nzw_compare`, `nzw_recheck`) where target-derived text sits in an `untrusted` object and `gone` requires a complete observation. |

## Die Zwergenbrigade

Findings are grouped by competency, each owned by one of eleven specialists (*Die Zwergenbrigade*). Presentation metadata lives separately from analytical logic in `src/brigade.rs`.

Motto: **Kleine Zwerge. Große Sorgfalt.**

| Dwarf | Role | Responsibility | Evidence level |
| --- | --- | --- | --- |
| `NetzZwerg` | Deterministic analyser | HTTP, DNS, connectivity, redirects and endpoint reliability | Source |
| `SicherheitsZwerg` | Deterministic analyser | TLS, security headers, cookies and security posture | Source |
| `LeistungsZwerg` | Deterministic analyser | Performance, latency, resource efficiency and Core Web Vitals | Source |
| `StrukturZwerg` | Deterministic analyser | Semantic HTML, document structure and structural integrity | Source |
| `ZugänglichkeitsZwerg` | Deterministic analyser | Accessibility, WCAG, ARIA and inclusive interaction | Source |
| `SuchZwerg` | Deterministic analyser | SEO, metadata, indexability and search visibility | Source |
| `InhaltsZwerg` | Deterministic analyser | Content quality, readability and language | Source |
| `GestaltungsZwerg` | Deterministic analyser | Visual integrity, responsive layouts and presentation | Rendered |
| `BrowserZwerg` | Deterministic analyser | Browser runtime, JavaScript, console and network failures | Rendered |
| `DokumentationsZwerg` | Reporting | Report generation and evidence presentation | Source |
| `KommandantZwerg` | Optional intelligence | Optional AI-assisted correlation, interpretation and diagnostic planning | Source |

## Interfaces over one engine

Every interface reads and writes through the same engine and local evidence store (`.nzw/evidence/evidence.db`), so identical evidence and configuration yield identical findings and verdicts:

| Interface | Purpose | Guide |
| --- | --- | --- |
| Command line (`nzw`) | Single-page audits, batches, same-origin scans, diffs, fix verification, active access-control probes, offline bundle verification and CI gates | [Command line](@/user-guide/command-line.md) |
| Zwergenleitstand (`nzw tui`) | Local terminal investigation workbench for live runs, L3 approval review and offline `--report` / `--history` exploration | [Terminal workbench](@/user-guide/terminal-workbench.md) |
| Desktop Workbench (`nzw-desktop`) | Early-alpha Dioxus interface for product owners and engineers reviewing decisions, domains and evidence | [Desktop workbench](@/user-guide/desktop-workbench.md) |
| MCP server (`nzw mcp`) | Stdio server giving coding agents structured run context, grouped issues, evidence and `nzw_recheck` | [MCP for agents](@/user-guide/mcp.md) |
| Access-control probes (`nzw probe`) | Explicitly authorised cross-identity `GET` checks from a scoped TOML file | [Access-control probes](@/user-guide/access-control-probes.md) |

## Standalone first, orchestrator-friendly

Per [ADR 0061](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0061-standalone-tool-with-external-orchestrator-support.md), NetzZwergenWacht is a **standalone tool**. A developer or CI job runs `nzw` without any external platform installed. An external orchestrator may invoke `nzw` one way for deep, episodic audits via CLI/JSON, local MCP or exported files — never through a shared database or callback credentials.

See [External orchestrator contract](@/user-guide/external-orchestrator.md) for the exact import mapping.

## Verdict vocabulary

NetzZwergenWacht does not publish a 0-to-100 score. Domains and runs use explicit epistemic states (`DomainVerdict`):

| State | Meaning | May mark target clean? |
| --- | --- | --- |
| `Passed` | Every required check ran and passed with sufficient coverage | Yes (within scope) |
| `Failed` | At least one finding crossed the policy threshold | No |
| `Insufficient evidence` | Required observations were unavailable, incomplete or inconclusive; never treated as a pass | **Never** |
| `Not evaluated` | Checks in this domain did not run | **Never** |
| `Execution error` | Collection or evaluation started and failed | **Never** |
| `Not applicable` | The check does not apply to the target | N/A |
| `Waived` | Explicitly suppressed by a documented waiver with reason and expiry | No (exception) |

## Evidence levels

Each collector reports an explicit `CollectorOutcome` (`Captured`, `Partial`, `Skipped`, `Unavailable` or `Failed`):

- **Source evidence (Level 1):** HTTP response metadata, headers, redirects, soft-404 baselines, HTML structure, TLS certificate details and opt-in DNS-over-HTTPS CAA records. Needs no browser and no external binary.
- **Rendered evidence (Level 2):** Headless Chromium via the built-in Node.js 22+ CDP harness — rendered DOM, request timeline, console errors, geometry, accessibility tree, cookies/storage and Core Web Vitals observations.
- **External instrument evidence (Level 3):** Optional `axe-core`, Lighthouse, `vnu` and `testssl.sh` integrations, each bounded by timeouts and restricted environments.

See [Diagnostic instruments](@/getting-started/instruments.md) for requirements and security boundaries.

## Project maturity at a glance

- **Pre-release (`0.5.0-alpha.1`):** synthetic loopback fixture benchmarks (15 scenarios) and scale benchmarks (100 / 1,000 / 10,000 pages) are published in [Benchmarks and evaluation](@/developer-guide/benchmarks-and-evaluation.md). No empirical validation has been published against a corpus of real production applications yet.
- **Established today:** deterministic HTTP/TLS/browser collection, **320 registered rules** (see [Rules](@/reference/rules.md)), Turso-backed `EvidenceStore` (`SCHEMA_VERSION = 17`), disposable JSONL crawl staging with 24-hour TTL, symmetric run comparison (`nzw diff`), CLI, `nzw probe`, `nzw evidence verify`, `nzw auth` non-secret profile management, MCP server and `Zwergenleitstand` TUI.
- **Optional agentic core:** 40-tool Rig `0.47.2` RAG catalogue (`ADR 0060`), nonce-framed untrusted inputs (`ADR 0052`), pure hypothesis evidence gate (`ADR 0053`), typed L0–L3 acquisition intents with dual budgets (`ADR 0055`), escalation ladder with SHA-256 approval specs (`ADR 0056`), lineage graph (`ADR 0057`), verifiable evidence bundles (`ADR 0059`), shadow-mode operational lessons (`ADR 0062`) and clean-room verification (`ADR 0063`).
- **Alpha / in progress:** desktop Workbench (M1 demonstration on macOS), OS keyring backend and optional RFC 8628 device flow for `nzw auth` (`ADR 0064`), live mid-run L3 steering hook, and DNS-pinning egress proxy for `axe-core` and Lighthouse subresources.

See [Status and roadmap](@/developer-guide/status-and-roadmap.md) for the full maturity matrix.

## What it does not do

- It does not produce a 0-to-100 quality score.
- Automated accessibility checks are **not** proof of WCAG or European Accessibility Act (EAA) legal compliance.
- It is not a full penetration-testing platform, exploit framework or employee-monitoring tool.
- It does not modify the application it audits.
- It is not a multi-tenant SaaS monitoring platform with RBAC, central scheduling or alert routing.
- A check that was skipped, failed or unavailable is never reported as passed.

## Where to go next

- Install `nzw` or pull a container: [Installation](@/getting-started/install.md).
- Run your first audit in five minutes: [Quick start](@/getting-started/quick-start.md).
- Review every command and option: [Command line](@/user-guide/command-line.md) and [Commands](@/reference/commands.md).
- Understand the guarantees and limits: [System guarantees](@/developer-guide/guarantees.md).
- Run it in pipelines: [Use it in CI](@/user-guide/ci.md).
