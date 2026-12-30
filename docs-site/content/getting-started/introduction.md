+++
title = "Introduction"
description = "What NetzZwergenWacht does, its maturity today, where it is heading and what it does not claim."
weight = 1
+++

NetzZwergenWacht is an evidence-driven external web quality and reliability auditing engine written in Rust. It observes a web application from the outside, evaluates those observations with deterministic rules and reports every finding with the evidence behind it.

A language model is optional. Collection, analysis, diffs, verification, CI gates and MCP inspection run with zero API keys. When you opt in to `KommandantZwerg`, agentic investigation and patrol synthesis reason over the same typed evidence snapshot without inventing measurements or overriding deterministic findings.

## Die Zwergenbrigade

Findings are grouped by competency, each owned by one of eleven specialists (*Die Zwergenbrigade*): `NetzZwerg`, `SicherheitsZwerg`, `LeistungsZwerg`, `StrukturZwerg`, `ZugänglichkeitsZwerg`, `SuchZwerg`, `InhaltsZwerg`, `GestaltungsZwerg`, `BrowserZwerg`, `DokumentationsZwerg` and `KommandantZwerg`.

Motto: **Kleine Zwerge. Große Sorgfalt.**

## Interfaces over one engine

Every interface reads and writes through the same engine and evidence store, so identical evidence and configuration yield identical findings and verdicts:

| Interface | Purpose | Guide |
| --- | --- | --- |
| Command line (`nzw`) | Single-page audits, same-origin scans, batches, diffs, fix verification, active access-control probes and CI gates | [Command line](@/user-guide/command-line.md) |
| Zwergenleitstand (`nzw tui`) | Local terminal investigation workbench for live runs and offline `--report` / `--history` exploration | [Terminal workbench](@/user-guide/terminal-workbench.md) |
| Desktop workbench (`nzw-desktop`) | Early-alpha Dioxus interface for product owners and engineers reviewing decisions, domains and evidence | [Desktop workbench](@/user-guide/desktop-workbench.md) |
| MCP server (`nzw mcp`) | Stdio server giving coding agents structured run context, grouped issues, evidence and `nzw_recheck` | [MCP for agents](@/user-guide/mcp.md) |
| Access-control probes (`nzw probe`) | Explicitly authorised cross-identity `GET` checks from a scoped TOML file | [Access-control probes](@/user-guide/access-control-probes.md) |

## Standalone first, orchestrator-friendly

Per [ADR 0061](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0061-standalone-tool-with-external-orchestrator-support.md), NetzZwergenWacht is a **standalone tool**. A developer or CI job runs `nzw` without any external platform installed. An external orchestrator (such as an attack-surface platform) may call `nzw` one way for deep, episodic audits via CLI/JSON, local MCP or exported files — never through a shared database or callback credentials.

## Verdict vocabulary

NetzZwergenWacht does not publish a 0 to 100 score. Domains and runs use explicit epistemic states:

| State | Meaning |
| --- | --- |
| `Passed` | Every required check ran and passed with sufficient coverage |
| `Failed` | At least one finding crossed the policy threshold |
| `Insufficient evidence` | Required observations were unavailable, incomplete or inconclusive; never treated as a pass |
| `Not evaluated` | Checks in this domain did not run |
| `Execution error` | Collection or evaluation started and failed |
| `Not applicable` | The check does not apply to the target |
| `Waived` | Explicitly suppressed by a documented waiver with scope and expiry |

## Project maturity at a glance

- **Pre-release (`0.4.1-alpha.1`):** no empirical validation has been published against a corpus of real applications yet. Treat findings as evidence to verify, not as a certified benchmark.
- **Established today:** deterministic HTTP/TLS/browser collection, 298 registered rules, `EvidenceStore`, CLI, `nzw probe`, MCP server, `Zwergenleitstand` TUI, and the first implemented wave of agentic mechanics (40-tool Rig RAG catalogue, typed L0–L3 acquisition intents, dual/deep budgets and SHA-256 Level 3 approval APIs).
- **Alpha / in progress:** desktop Workbench (M1 demonstration), cooperative cancellation for `investigate`/`patrol`, interactive TUI approval prompt for Level 3 escalations, and `Accepted` trust/verification core modules (`0052`, `0053`, `0054`, `0057`, `0059`, `0062`, `0063`) with follow-up UI/store wiring in progress.

See [Status and roadmap](@/developer-guide/status-and-roadmap.md) for the full picture.

## What it does not do

- It does not produce a 0 to 100 quality score.
- Automated accessibility checks are not proof of WCAG or European Accessibility Act compliance.
- It is not a full penetration testing platform or an employee-monitoring tool.
- It does not modify the application it audits.
- It is not a multi-tenant SaaS monitoring platform with RBAC, central scheduling or alert routing.
- A check that was skipped, failed or unavailable is never reported as passed.
