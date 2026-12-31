+++
title = "Glossary"
description = "Canonical terminology used across NetzZwergenWacht: domains, evidence states, crawls, probes, workbenches and agentic safeguards."
weight = 5
+++

Each entry states the meaning as NetzZwergenWacht uses it, with links to the relevant guide or ADR where applicable.

## Core concepts

**Die Zwergenbrigade.** The eleven specialist roles (`NetzZwerg`, `SicherheitsZwerg`, `LeistungsZwerg`, `StrukturZwerg`, `ZugänglichkeitsZwerg`, `SuchZwerg`, `InhaltsZwerg`, `GestaltungsZwerg`, `BrowserZwerg`, `DokumentationsZwerg` and `KommandantZwerg`) registered in `src/brigade.rs`. Display names are German; module names and technical identifiers are ASCII British English.

**Zwergenleitstand.** The interactive Ratatui terminal workbench launched via `nzw tui`.

**Zwergenprüfstand.** The controlled local fixture suite used for evaluation and browser/crawler tests (`scripts/benchmark/`).

**DomainVerdict.** The explicit seven-state verdict enum used instead of a 0–100 score: `Passed`, `Failed`, `Insufficient evidence`, `Not evaluated`, `Execution error`, `Not applicable` and `Waived`.

**EvidenceSnapshot.** The immutable typed record of everything collected during one observation of a target. Analysers and offline query tools read `&EvidenceSnapshot` and never re-fetch the target behind it.

**EvidenceRef.** A structured pointer linking every finding back to the captured observation that justifies it.

**CollectorOutcome.** Explicit producer outcome state (`Captured`, `Partial`, `Skipped`, `Unavailable`, `Failed`). Missing or failed measurements never collapse into `0`, `false` or `Passed`.

**Measurement&lt;T&gt;.** Wrapper type distinguishing a measured value (`0` or `false` included) from an unavailable, skipped or failed measurement.

**Waiver.** A time-bounded, justified exception (`rule_id`, `reason`, `expires_at_unix_secs`) that suppresses a rule from failing the policy gate until expiry. Waivers never hide the underlying observation.

## Crawling, storage and comparison

**EvidenceStore.** The embedded Turso database under `.nzw/evidence/evidence.db` (`SCHEMA_VERSION = 17`) storing immutable runs, findings, subresources, systemic issues, verdicts, batched warm-scan validators and content-addressed screenshots.

**CACHE_RULES_VERSION.** Integer cache epoch (currently `3`) incremented whenever rule semantics change (such as splitting `such.meta.title_length`), invalidating incompatible cached page entries automatically.

**Staged crawl.** Incremental per-page JSONL durability under `<evidence_dir>/.staging/` flushed every `64` pages with a 24-hour TTL (`STAGED_PAGE_TTL_SECS = 86_400`) and unique run IDs (`scan_run_id(&seed)`).

**Soft404Baseline.** Origin probe testing how the target responds to a synthetic nonexistent path. When unconfirmed, `netz.http.soft_error` emits `Unavailable` rather than coercing it to `Passed`.

**Unverified finding.** A finding in `nzw diff` or `nzw verify` whose rule was skipped, unavailable or absent on either baseline or current, or whose page disappeared from the current crawl. Never treated as `new` or `resolved`.

**Evidence bundle.** A deterministic stored-ZIP archive with `manifest.json` and per-file SHA-256 hashes verified offline via `nzw evidence verify` (`ADR 0059`).

## Security and policy

**TargetPolicy.** Validation policy controlling allowed schemes (`http`/`https`), host resolution and private/loopback/link-local blocking (`PublicOnly` by default, `AllowPrivate` via `--allow-private`).

**ExecutionBudget.** Explicit governance bounds covering concurrency, timeouts, payload caps, crawl depth/pages and cancellation signals.

**CredentialScope.** Tuple of `(provider, base_url)` preventing an API key or token meant for one endpoint from being sent to another (`ADR 0023`, `ADR 0064`).

**Active access-control probe (`nzw probe`).** Authorised, scoped, `GET`-only, no-redirect cross-identity test using `NZW_PROBE_*` credentials (`ADR 0051`). Outputs `VIOLATED`, `ENFORCED` or `INCONCLUSIVE`.

## Optional AI and agentic investigation

**NonceEnvelope.** Per-run 128-bit cryptographic delimiter (`<evidence-{token}>...</evidence-{token}>`) wrapping untrusted page-derived content in LLM prompts, paired with `boundary_spoof_attempts` counting (`ADR 0052`).

**Hypothesis evidence gate.** Pure check (`ObservationPresence`, `BaselineContrast`, `NegativeControl`) ensuring no hypothesis persists as `Supported` or `Rejected` on uncited, failed, skipped or unavailable evidence (`ADR 0053`).

**AcquisitionRequest.** Closed typed enum representing allowed follow-up actions inside the bounded orchestration loop (`ADR 0055`).

**ApprovalSpec.** SHA-256 hash-bound specification for Level 3 escalation requests requiring an attributed `OperatorDecision` (`ADR 0056`).

**LineageGraph.** Relational graph (`lineage_nodes` / `lineage_edges`) recording goals, intents, snapshots, hypotheses and operator decisions without mutating `EvidenceSnapshot` (`ADR 0057`).

**Operational lesson.** Deterministic single-`ApplicationId` record (`Positive`/`Negative`/`Caution`) with `withdrawn_at_unix_secs` retraction and `Off`/`Shadow`/`Inject` rollout (default `Off`; `ADR 0062`).

**Clean-room verification.** Two-stage verification combining model-free deterministic replay with optional blind isolated verification (`ADR 0063`).

**MCP.** Model Context Protocol JSON-RPC 2.0 stdio interface exposed by `nzw mcp` (`ADR 0036`, `ADR 0050`).
