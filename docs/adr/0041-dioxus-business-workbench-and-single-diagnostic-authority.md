# 0041. Dioxus Business Workbench and a single diagnostic authority

## Status

Accepted

## Context

The engine now has shared orchestration (`orchestration::execute_scan_observed`, `execute_check_observed`, ADR 0037), a bounded diagnostic event model (ADR 0011), a durable evidence store (ADR 0033, 0039) and cold/warm scan equivalence. Stakeholder feedback justifies a graphical interface for product managers, owners, technical leadership and QA, in addition to the engineer-facing Ratatui workbench (ADR 0010 to 0015). Engine hardening is still open (`netzzwergenwacht-wi8`, `-9th`, `-1mo`).

Inspection of `develop` shows what a second graphical client would inherit:

- CLI, Ratatui and MCP already call the same `execute_*` functions and the `persist_*_run` functions live in `orchestration`. What differs is the lifecycle around them. The CLI persists `check`, `investigate`, `patrol` and `scan` runs to the evidence store and records a store failure on the report. Ratatui persists only its reconnaissance crawl to the store. Its live check, investigation and patrol write nothing there, and its report export appends to a separate JSON history file. MCP persists nothing by design. Each CLI command also computed its own deadline reserve (now `orchestration::RunDeadline`).
- Orchestration has a deadline but no cancellation input. The Ratatui runtime implements cancellation itself (a `watch` flag plus `JoinHandle::abort` and a settle deadline in `src/tui/runtime.rs`).
- Verdict types exist outside the presentation layer (`analysis::assessment::DomainVerdict`, `QualityAssessment`, `config::evaluate_policy`, `investigation::ReleaseReadinessAssessment`). `DomainVerdict` has no "execution error" state.
- `EvidenceStore` already exposes typed reads (`runs`, `coverage`, `findings`, `pages`, `resources`, `systemic_issues`).

## Decision

1. Dioxus is a second presentation client, not a second engine. There is one diagnostic authority. Identical evidence and configuration must give identical findings, verdicts and readiness in the CLI, Ratatui, MCP and Dioxus. A cross-interface equivalence test enforces this (`tests/interface_equivalence.rs`), and each new interface adds itself to it.
2. The GUI may configure, launch, cancel, observe, filter, sort and display. It must not collect, crawl, compute severity, readiness, regressions or scores, or turn missing evidence into a pass.
3. Shared use-case code moves into library modules before the GUI depends on it: a run lifecycle that owns execution, persistence, cancellation and failure mapping, consumed by CLI, Ratatui, MCP and Dioxus. Cooperative cancellation becomes part of that contract.
4. Presentation models are introduced only where an existing domain type cannot be displayed directly. They are derived views over domain results and never hold independent verdict logic. Candidate names from the brief (`ProductOverview`, `ReleaseReadiness`, `AuditComparison` and so on) are inventoried against existing types first.
5. The verdict vocabulary shown to users is Passed, Failed, Insufficient evidence, Not evaluated and Execution error, and it comes from the engine: `Pass`, `Fail`, `InsufficientEvidence`, `NotEvaluated` and `ExecutionError` of `DomainVerdict` (with `AcceptanceOutcome::Error` for the policy outcome). `NotApplicable` and `Waived` remain as separate states. `NotEvaluated` means no check in the domain ran. `ExecutionError` means a collector the domain depends on failed and nothing else was established, which is a fault in the audit and says nothing about the target. Missing evidence never yields a positive verdict. No 0 to 100 quality score is introduced without an empirically justified measurement model (ADR 0016).
6. Agent conclusions are visually and structurally distinct from deterministic findings and carry evidence references.
7. A functioning GUI is not production acceptance. Known limitations are documented per milestone.
8. **Retention.** Every interface that runs a check, investigation, patrol or scan records it in the evidence store under the same run identifiers as the CLI, so a store-backed history shows runs from every interface. Ratatui is aligned with the CLI. The MCP audit and scan tools stay side-effect free by design, and are labelled as such. Cancelled runs are not recorded as finished runs.
9. **Release readiness.** For scans and checks the product overview shows the policy acceptance outcome (`AcceptanceOutcome`) as the readiness verdict, together with the evaluated policy, and shows each quality domain's `DomainVerdict` beside it. The investigation's `ReleaseReadinessState` appears only in investigation views, labelled as an investigation assessment. The three vocabularies are not merged and the GUI maps none of them to another. A run with no acceptance outcome, for example one that was never audited, is shown as not audited.
10. **Stored verdicts.** A run's assessment and acceptance outcome are stored with the run, as the caller computed them, and read back unchanged. They are not recomputed from partial evidence on read. A run recorded without verdicts has none, and the interface says so.

## Consequences

- Engine hardening and GUI work proceed in parallel. The GUI does not wait for persistence or calibration work, and it makes no readiness claims on its behalf.
- The first slices are refactors of existing code (shared run lifecycle, cancellation) with characterisation tests, not new UI.
- Ratatui behaviour must be preserved while its lifecycle code moves. This is the main regression risk.
- The `DomainVerdict` gap (no execution-error state) needs an engine-level change with its own tests.

## Status history

- 2026-12-30 clarification (`netzzwergenwacht-a7v.3.3`, ADR 0050): Decision 8's note that MCP audit and scan tools are side-effect free applies to `nzw_audit_url` and `nzw_scan_site`; `nzw_recheck` explicitly records recheck runs in the configured store and is labelled as a writing/network tool in MCP descriptions. MCP store read tools confine `db_path` inside the fixed `options.evidence_dir` and open databases via `EvidenceStore::open_read_only`.
