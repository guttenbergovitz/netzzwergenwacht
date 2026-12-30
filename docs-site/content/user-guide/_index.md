+++
title = "User guide"
description = "Command line, CI gates, LLM auth, evidence bundles, investigations, patrols, both workbenches, MCP, access-control probes, external orchestrators and security."
sort_by = "weight"
weight = 2
+++

Every interface runs the same engine and reads the same evidence store, so identical evidence and configuration yield identical findings and verdicts.

- [Command line](@/user-guide/command-line.md) — all 16 `nzw` subcommands, output formats, `.nzwignore`, waivers and diff workflows.
- [Use it in CI](@/user-guide/ci.md) — exit codes, quality gates, GitHub Actions, GitLab CI, SARIF/JUnit and regression-only checks.
- [Investigations and patrols](@/user-guide/investigate-and-patrol.md) — `KommandantZwerg`, dynamic tool catalogue, dual budgets, L0–L3 ladder and recurring patrol memory.
- [LLM provider authentication](@/user-guide/llm-auth.md) — `nzw auth` non-secret profiles, supported providers (OpenAI, Anthropic, Ollama, OpenCode Go, Kimi, Google AI Studio, Vertex AI) and planned keyring/device flow.
- [Evidence store and bundles](@/user-guide/evidence-bundles.md) — `.nzw/evidence`, disposable crawl staging, warm revalidation and offline `nzw evidence verify`.
- [Terminal workbench](@/user-guide/terminal-workbench.md) — `Zwergenleitstand` (`nzw tui`) views, keymap, Mission Review and offline exploration.
- [Desktop workbench](@/user-guide/desktop-workbench.md) — early-alpha Dioxus interface (`nzw-desktop`).
- [MCP for agents](@/user-guide/mcp.md) — `nzw mcp` stdio server for coding agents, tools, resources and prompts.
- [Access control probes](@/user-guide/access-control-probes.md) — authorised cross-identity `GET` checks (`nzw probe`).
- [External orchestrator contract](@/user-guide/external-orchestrator.md) — one-way episodic integration and strict verdict import mapping (`ADR 0061`).
- [Security and privacy](@/user-guide/security-and-privacy.md) — target validation, DNS pinning, egress boundaries, redaction, nonce framing and retention.
