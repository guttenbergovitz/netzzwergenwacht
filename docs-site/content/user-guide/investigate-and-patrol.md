+++
title = "Investigations and patrols"
description = "Bounded hypothesis-driven investigation with KommandantZwerg, dynamic 40-tool RAG catalogue, dual budgets, L0–L3 escalation ladder, cooperative cancellation and recurring local patrols."
weight = 3
+++

Deterministic audits (`check`, `scan`, `batch`, `diff`, `verify`) require no language model. `investigate` and `patrol --ai` opt in to `KommandantZwerg`, which reasons over the same typed `EvidenceSnapshot` under code-enforced safety and budget bounds.

## Investigations

```bash
export NZW_LLM_API_KEY=...        # or OPENCODE_API_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY
nzw investigate https://example.org --objective "Assess release readiness"
nzw investigate https://example.org --format markdown --audience po
```

You can also connect providers via non-secret profiles (`nzw auth login ...`); see [LLM provider authentication](@/user-guide/llm-auth.md).

### What happens if no model is configured

Aligned with `ADR 0026` Option A, `nzw investigate` still runs and retains the deterministic collection and analysis baseline first, renders it in the requested format, prints `agentic investigation not completed` to stderr and exits **`2`** without fabricating an investigation. Unsupported output formats are rejected before any network call.

### Safeguards enforced in Rust

- **Dynamic tool catalogue (`ADR 0060`):** `KommandantZwerg` discovers and invokes tools from a 40-tool catalogue via `search_tools`, `describe_tool` and `invoke_tool`, backed by Rig `0.47.2` `InMemoryVectorIndex`. Discovery uses an offline feature-hash embedder by default so model-written queries never leave your host. An optional loopback-only HTTP embedder can be configured via `[embedder]` in `nzw.toml` or `--embedder-url` / `--embedder-model` / `--embedder-api` (`ollama` or `openai-compatible`); public hosted embedder endpoints are rejected at validation time.
- **Typed acquisition intents and dual budgets (`ADR 0055`):** follow-up work uses the closed `AcquisitionRequest` enum (`acquire`), never arbitrary shell commands or free-form JSON. Deterministic baseline spend is isolated from model proposals; follow-up work and Level 2 browser renders consume separate `follow_up` and `deep_budget` pools under one shared deadline. Quiet-mode wake fingerprinting suppresses redundant planner wakes when nothing changed.
- **Escalation ladder and loop guards (`ADR 0056`):** follow-ups carry L0–L3 rungs, code-level loop guards and duplicate-refusal caps. Level 3 specs stay `blocked` with a SHA-256 `ApprovalRequest` until an attributed `OperatorDecision` for that exact spec hash is supplied.
- **Nonce-framed untrusted input (`ADR 0052`):** target-derived fields are wrapped in per-run 128-bit `<evidence-{token}>` delimiters with control/`BiDi` stripping, `boundary_spoof_attempts` counting and explicit truncation metadata (`8 KiB` / `32 KiB` byte budgets).
- **Hypothesis evidence gate (`ADR 0053`):** a pure gate checks `ObservationPresence`, `BaselineContrast` and `NegativeControl` roles across all follow-up tools before any hypothesis persists as `Supported` or `Rejected`. Uncited, failed, skipped or unavailable claims downgrade to `inconclusive` with named `missing_evidence` roles and `gate_reason`.

Configured model providers receive diagnostic content (findings, headers, URLs, citations and bounded excerpts). Read [Security and privacy](@/user-guide/security-and-privacy.md) before configuring an external API.

## Patrols

```bash
nzw patrol https://example.org --max-pages 10
nzw patrol https://example.org --max-pages 10 --ai
nzw patrol --targets applications.toml --browser
```

A patrol maintains operator-local application memory under `.nzw/memory`, allowing subsequent runs to compare against earlier observations, reuse unchanged pages and report anomalies against history.

- **Deterministic by default:** LLM escalation (`KommandantZwerg` and specialists) runs **only** when you pass `--ai` explicitly. Ambient API keys in your shell never send page evidence to a model during a plain `nzw patrol`.
- **Honest failure handling:** a patrol whose fetches fail is never reported as quiet, and a failed or cancelled run never overwrites previously retained healthy baseline or latest reports in memory.
- **Portfolio bounds:** `applications.toml` is capped at **64 applications** and shares one global `audit_timeout` deadline. An entry with `allow_private = true` is refused unless you also pass `--allow-private` (or enable `[policy] allow_private = true` in an explicit config file).
- **Memory validation caps:** files in `.nzw/memory` are validated on load for schema version, `app_id`, origin binding, maximum size (**16 MiB**) and collection caps (**2,000 remembered pages**).

## Cooperative cancellation

`CancellationSignal` reaches `check`, `scan`, `investigate` and `patrol`:

- Cancelled investigations stop promptly and cancel pending Level 3 approvals.
- Cancelled patrols skip overwriting retained memory.

## Implementation status and current limits

- **Implemented core modules:** `src/patrol/lessons.rs` (deterministic single-`ApplicationId` shadow-mode operational lessons, default `off`; `ADR 0062`), `src/investigation/clean_room.rs` (Stage 1 model-free replay + Stage 2 blind verification; `ADR 0063`), `src/investigation/evidence_version.rs` (`ADR 0054`) and `src/investigation/lineage.rs` (`ADR 0057`).
- **Level 3 approval modal (`Zwergenleitstand`):** press `A` to review pending `ApprovalRequest` specs (displaying full SHA-256 `spec_sha256`), record attributed approve/reject decisions and steer queued intents (`p`, `+/-`, `C`). Live mid-run steering into an actively executing investigation task is still pending.
- **Live UI/store wiring:** stale-narrative badges (`ADR 0054`) and full lineage write-through (`ADR 0057`) are still being wired into all Workbench screens.

See [Agentic architecture](@/developer-guide/agentic-architecture.md) for module-level details.
