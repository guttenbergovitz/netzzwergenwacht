# Competitive Landscape and Positioning

This document records verified observations from public documentation, source repositories and recorded benchmarks of reference tools, and summarises concrete architectural lessons for `NetzZwergenWacht`. Competitive differentiation claims remain hypotheses until validated on shared real-world corpora (`netzzwergenwacht-cmm.6`).

## 1. Strategic Framing

Each leading tool answers a distinct primary question:

| Tool | Primary Question | Licence | Role Relative to NZW |
|---|---|---|---|
| **SquirrelScan** (`0.0.199`) | *What should be fixed on this website?* | MIT (local engine) | Closest product competitor (website QA & coding-agent fix loop) |
| **SiteOne Crawler** | *How does this site score across crawlable technical checks and CI gates?* | MIT | Direct technical QA & CLI/export inspiration and benchmark target (retained in full scope) |
| **ARTEX** (`0.7.3`) | *Which vulnerabilities can be discovered and proven autonomously?* | AGPL-3.0 | Closest architectural reference for agentic graph exploration and clean-room verification (conceptual inspiration only; **zero code copied**) |
| **NetzZwergenWacht** | *Does the delivered web application meet our technical standards, and what evidence proves or limits that verdict?* | MIT | Web Quality Assurance & Governance Engine combining deterministic rigor, dual-graph investigation and verifiable handoff |

## 2. Reference Products

| Product | Verified Capabilities (Public Docs / Source) | Lessons Adopted / Targeted by NZW | NZW Differentiation Hypothesis |
|---|---|---|---|
| **SquirrelScan** (`0.0.199`, `docs.squirrelscan.com`) | 380+ rules across 15+ categories (SEO, performance, security, accessibility, content, Agent Experience); audit profiles (`quick`/`surface`/`full`); smart rate-limit backoff distinguishing resolved, unverified and unvisited pages; local & cloud MCP; `audit-website` coding-agent fix loop (`Audit → Map → Fix → Re-audit` with `--refresh` and compact LLM output); cloud dashboard & shared reports. | Audit profiles, unverifiable vs broken semantics, compact LLM/MCP outputs, batchable remediation handoff and fix-loop ergonomics ([ADR 0066](../adr/0066-deterministic-remediation-handoff-and-finding-lifecycle.md)), zero-friction onboarding (`netzzwergenwacht-cmm.2`). | Local browser instruments (no mandatory cloud render), explicit coverage/evidence-honesty gates (`InsufficientEvidence`), dual-graph investigation ([ADR 0065](../adr/0065-dual-graph-asset-and-exploration-architecture.md)), clean-room verification ([ADR 0063](../adr/0063-clean-room-verification-for-findings-and-probes.md)) and verifiable offline bundles ([ADR 0059](../adr/0059-exportable-evidence-manifest-and-offline-verifier.md)). |
| **SiteOne Crawler** (`crawler.siteone.io`) | Fast single-binary crawl with modular analysers (SEO/OpenGraph, Security/Cookies/TLS, Accessibility, Performance, Best Practices); structured JSON/HTML/TXT/Markdown exports; diagnostic codes (`aplCode`); weighted 5-category score (0–10); CI regression baseline (`--ci`, `--ci-max-score-drop`). | Best-practice checks (inline SVG hygiene, DOM depth, unlinked phone numbers, HTTP/3 `alt-svc`), CI exports (`junit`/`github`/`sitemap`/`llms`), fix-first prioritisation, head-to-head fixture and scale benchmarks (`netzzwergenwacht-cmm.5`, `netzzwergenwacht-cmm.1`). | Evidence-bound `Measurement<T>` semantics (never coercing missing/skipped checks into passes), live CDP browser/AX/CWV depth, agentic investigation and cryptographically verifiable bundles. |
| **ARTEX** (`0.7.3`, `AGPL-3.0`) | Single Go binary + embedded Next.js UI + PostgreSQL; closed-loop **planner–worker** multi-agent engine; **dual graph** (global Asset Graph + per-task Exploration Graph); recording MITM proxy binding findings to raw HTTP request/response pairs; intercept/approval gates and token budgets; built-in source-code analysis; clean-room retest workflow. | Clean-room two-stage verification (already adopted in [ADR 0063](../adr/0063-clean-room-verification-for-findings-and-probes.md)); dual-graph asset + exploration model with planner–worker orchestration ([ADR 0065](../adr/0065-dual-graph-asset-and-exploration-architecture.md), `Proposed`); finding lifecycle with evidence-bound transitions ([ADR 0066](../adr/0066-deterministic-remediation-handoff-and-finding-lifecycle.md), `Proposed`); optional read-only source-repository correlation ([ADR 0067](../adr/0067-optional-source-repository-correlation-adapter.md), `Proposed`). **No AGPL-3.0 code is copied.** | MIT licence, zero mandatory PostgreSQL/server daemon, strict zero-LLM deterministic core, Web QA/accessibility/performance breadth alongside controlled active checks, and independent black-box assurance by default. |
| **Sitebulb** (`sitebulb.com`) | Context-sensitive prioritised hints, page-level evidence association, crawl/directory structure analysis, representative sampling. | Findings must carry context, significance, and affected-page provenance rather than raw metrics. | Open-source CLI/library + agentic cross-domain reasoning rather than a desktop-only SEO crawler. |
| **Silktide** (`silktide.com`) | Digital quality governance, clustering repeated defects into systemic/template issues, portfolio-level tracking. | Cluster repeated findings (e.g. 300 missing attributes from one shared component) into systemic remediation opportunities. | Lightweight self-hosted execution without heavyweight enterprise SaaS lock-in. |
| **Siteimprove** (`siteimprove.com`) | Organisational quality objectives, accessibility governance, responsibility assignment, verified fix tracking. | Configurable quality objectives and explicit verification of completed fixes. | Developer- and PM-friendly open-source workflow with transparent local/BYO-LLM control. |
| **Sitelemetry** (`sitelemetry.com`) | MCP server delivering structured multi-pillar evidence (security, SEO, AI visibility, accessibility, performance) to coding agents; `localhost` support; SARIF CI output. | Serve both human stakeholders and external coding agents (JSON schemas, local MCP interface). | Built-in `KommandantZwerg` investigation loop and stakeholder-ready briefs, not only an MCP data feed for IDE agents. |

## 3. Epistemic Honesty Note

Rigor around unverified/unvisited pages is **not** an exclusive advantage of NZW — `SquirrelScan`, for example, also separates resolved findings from unverified checks and unvisited pages. NZW's claim to qualitative leadership must therefore rest on **measurable execution**: verifiable cross-tool benchmarks (`docs/evaluation/fixture-benchmark.md`), real-world audit corpora (`netzzwergenwacht-cmm.6`), reproducible scale tests (`netzzwergenwacht-cmm.1`), and end-to-end evidence-backed verification ([ADR 0059](../adr/0059-exportable-evidence-manifest-and-offline-verifier.md), [ADR 0063](../adr/0063-clean-room-verification-for-findings-and-probes.md), [ADR 0066](../adr/0066-deterministic-remediation-handoff-and-finding-lifecycle.md)).

## 4. Specialist Measurement Engines (Reuse Policy)

Rather than reimplementing mature engines in Rust, NZW integrates established standards behind typed adapter contracts with version provenance:

- **Lighthouse** (Core Web Vitals & performance diagnostics)
- **axe-core** (rendered-DOM accessibility rules)
- **Chromium DevTools Protocol (CDP)** (runtime console/network/layout observations)
- **`rustls` / `x509-parser`** (TLS handshake and certificate inspection)
- **Optional host binaries:** `vnu` (HTML conformance) and `testssl.sh` (TLS protocol/cipher enumeration)
