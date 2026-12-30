+++
title = "Investigations and patrols"
description = "Bounded hypothesis-driven investigation with KommandantZwerg, dynamic tool selection and recurring local patrols."
weight = 3
+++

## Investigations

```bash
export NZW_LLM_API_KEY=...        # or OPENAI_API_KEY / ANTHROPIC_API_KEY
nzw investigate https://example.org --objective "Assess release readiness"
nzw investigate https://example.org --format markdown --audience po
```

An investigation starts with deterministic evidence collection and then runs `KommandantZwerg` over a bounded orchestration loop:

- **Dynamic tool catalogue (ADR 0060):** `KommandantZwerg` can discover and invoke tools from a 40-tool catalogue via `search_tools`, `describe_tool` and `invoke_tool`, backed by Rig `0.47.2` `InMemoryVectorIndex`. Discovery uses an offline feature-hash embedder by default so model-written queries never leave your host; loopback-only HTTP embedders exist in the engine API (TOML/CLI configuration is still pending).
- **Typed acquisition intents and dual budgets (ADR 0055):** follow-up work uses the closed `AcquisitionRequest` enum (`acquire`), never arbitrary shell commands or free-form JSON. Deterministic baseline spend is protected from model proposals; follow-up work and Level 2 browser renders consume separate `follow_up` and `deep_budget` pools under one shared deadline. Quiet-mode wake fingerprinting skips redundant planner wakes when nothing changed.
- **Escalation ladder and loop guards (ADR 0056):** follow-ups carry L0–L3 rungs, code-level loop guards and duplicate-refusal caps. Level 3 specs remain `blocked` with a SHA-256 `ApprovalRequest` until an attributed `OperatorDecision` for that exact spec is supplied via the scheduler API.
- **Citation discipline:** a hypothesis that requests evidence without citing an observation is recorded as `inconclusive`, and failed tool executions never produce passing claims.

Configured model providers receive diagnostic content (findings, headers, URLs, citations and bounded excerpts). See [Security and privacy](@/user-guide/security-and-privacy.md) before configuring an external provider.

## Patrols

```bash
nzw patrol https://example.org --max-pages 10
nzw patrol https://example.org --max-pages 10 --ai
nzw patrol --targets applications.toml --browser
```

A patrol keeps operator-local application memory in `.nzw/memory`, so later runs compare against earlier observations, reuse unchanged pages and report anomalies against history.

By default a patrol is deterministic on the model side: LLM escalation (`KommandantZwerg` and specialists) runs only when you pass `--ai` explicitly — an API key present in your shell environment alone never sends page evidence to a model. With `--ai`, a configured model route is still required. A patrol whose fetches fail is never reported as quiet, and a failed run does not overwrite previously retained healthy baseline or latest reports in memory.

Portfolio patrol files (`applications.toml`) are capped at 64 applications and share one global `audit_timeout` deadline. An entry with `allow_private = true` is refused unless you also pass `--allow-private` (or enable `[policy] allow_private = true` in an explicit config file). Memory files in `.nzw/memory` are validated on load for schema version, `app_id`, origin binding, file size (16 MiB) and collection caps (2,000 remembered pages).

## Current limitations

- **Level 3 approval modal (`Zwergenleitstand`):** press `A` to review pending `ApprovalRequest` specs (with full SHA-256 `spec_sha256`), record attributed approve/reject decisions and steer queued intents (`p`, `+/-`, `C`). Live mid-run steering during an active investigation task still awaits cooperative cancellation (`investigate`/`patrol`).
- **Cancellation:** cooperative `CancellationSignal` reaches `check`, `scan`, `investigate` and `patrol` (cancelled investigations cancel pending L3 approvals; cancelled patrols skip overwriting retained memory).
- **Citation and evidence gate (ADR 0053):** a pure gate evaluates `ObservationPresence`, `BaselineContrast` and `NegativeControl` roles across all follow-up tools; uncited, failed, skipped or unavailable claims are downgraded to `inconclusive` with named `missing_evidence` roles and `gate_reason`.
- **Planned safeguards not yet implemented:** persistent shadow-mode lessons ([ADR 0062](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0062-evidence-gated-operational-lessons-in-shadow-mode.md)) and clean-room verification ([ADR 0063](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0063-clean-room-verification-for-findings-and-probes.md)).

For internal architecture and trust boundaries, see [Agentic architecture](@/developer-guide/agentic-architecture.md).
