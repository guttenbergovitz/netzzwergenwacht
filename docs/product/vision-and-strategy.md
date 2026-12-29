# Product Vision and Strategy

## 1. Authoritative Product Definition

> **NetzZwergenWacht** is an open-source, agentic web quality investigation system. A brigade of specialised diagnostic agents collaboratively investigates, measures and explains the reliability, security, accessibility, performance and overall quality of web applications.

> **Operational Mission (Autonomous Web Quality Patrol)**: NetzZwergenWacht autonomously patrols digital applications, learns their externally observable structure, identifies changes and emerging quality risks, selectively deploys specialist diagnostic agents and maintains evidence-backed institutional memory across recurring patrols.

**We are not building another website auditor. We are building a virtual team of website auditors.**

Deterministic collection and analysis are the essential **foundation** of NetzZwergenWacht, not the limit of its capabilities.

## 2. Explicit Non-Positioning

NetzZwergenWacht must **not** be positioned as:

- A replacement for engineering teams or human QA/accessibility specialists.
- An employee surveillance or personal-blame tool.
- A complete penetration testing platform.
- A legal compliance certification authority (automated checks never prove WCAG or EU Accessibility Act compliance).
- A generic SEO crawler, a Lighthouse wrapper, or a speculative chatbot.
- An autonomous system that modifies production applications.
- A multi-tenant continuous-monitoring or SaaS control plane: platform scheduling, alert pipelines, RBAC, remote multi-user auth and a central portfolio database belong to an external orchestrator (such as Ravner), not to NZW core (see [ADR 0061](../adr/0061-standalone-tool-with-external-orchestrator-support.md)).

## 3. Target Stakeholders & Jobs To Be Done

| Stakeholder | Core Questions | Required Outputs |
|---|---|---|
| **Project Manager** | Are we ready for release? What needs immediate attention vs what can wait? Were agreed fixes actually implemented? | Concise executive brief, prioritised action list, delivery/release risks, verification status, actionable tickets. |
| **Product Owner** | Do critical user journeys work reliably? Where is customer friction? Which fixes have the highest product value? | User-impact-oriented findings, journey assessments, backlog candidates with acceptance criteria and explicit uncertainty. |
| **CTO / Engineering Management** | Are we accumulating systemic quality debt? Which issues are architectural/template-level? How do applications compare over time? | Cross-domain correlations, systemic issue clusters, evidence-backed risk register, historical trends. |
| **SRE / QA / Technical Specialists** | Which observations support a finding? Can it be reproduced? What changed since the baseline? | Structured evidence artefacts, tool versions, reproduction steps, machine-readable JSON/SARIF, investigation traces. |

## 4. Operating Modes

1. **Autonomous Patrol (`nzw patrol`)** *(Flagship)*: Local, episodic patrol against target URLs with operator-local institutional memory. Discovers application topology and locales, retrieves memory, plans stratified sampling, runs low-cost deterministic checks, escalates material anomalies selectively to `KommandantZwerg` and specialists, updates memory, and emits a change-oriented situation report.
2. **Deterministic Audit (`nzw check`)**: Runs configurable deterministic rules with zero LLM dependencies. Built for CI/CD quality gates, baselines, and offline/restricted environments.
3. **Application Scan (`nzw scan`)**: Bounded same-origin crawl and analysis with explicit coverage partition and evidence retention — the primary unit of an episodic deep audit.
4. **Agentic Investigation (`nzw investigate`)**: Explicitly commissioned specialist investigation where `KommandantZwerg` interprets stakeholder objectives, delegates typed diagnostic tools, formulates and tests falsifiable hypotheses, and produces stakeholder-ready reports.
5. **Verification Investigation (`nzw verify`)**: Re-investigates previously identified findings or remediation tasks and distinguishes confirmed resolution from missing or incomparable evidence.
6. **Access Control Probe (`nzw probe`, ADR 0051)**: Explicitly commissioned cross-identity read checks from a signed-in scope file — only by separate operator authorisation, never started by `check`/`scan` or by default orchestrator calls.

## 5. Positioning relative to Ravner and external orchestrators (ADR 0061)

NetzZwergenWacht is **a standalone tool** that can also be called optionally by an external orchestrator such as **Ravner** for episodic "heavy artillery" support — a deep audit when one is needed from time to time.

- **Stand-alone first.** A developer or CI job runs `nzw` directly (CLI, TUI, desktop Workbench or local MCP) without Ravner installed or running. NZW never connects back to Ravner and needs no Ravner credentials or services.
- **One-way invocation.** Ravner invokes `nzw` through non-interactive CLI (JSON report and documented exit codes), the local MCP server, or report/evidence-bundle files (ADR 0059 once implemented). Communication crosses a process or file boundary, never a shared database schema.
- **Complementary depth, not duplicate platforms.** Ravner remains broad and continuous (asset discovery, templates, uptime, scheduling, RBAC, alerts). NZW supplies deep, episodic, evidence-backed diagnostics (rendered DOM, accessibility, laboratory CWV, content/visual integrity, cross-identity probes under explicit authorisation, and fix verification).
- **Honest import.** An external importer must keep `Insufficient evidence`, `Not evaluated`, `Execution error` and `unverified`/`not_established` distinct from clean passes and confirmed fixes, and must not diff incomparable runs into mass new/resolved changes. The full invocation and import rules are in [ADR 0061](../adr/0061-standalone-tool-with-external-orchestrator-support.md).
