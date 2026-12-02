# Workbench presentation contracts: inventory

Status: inventory of 2026-12-01 on `develop`. It supports [ADR 0041](../adr/0041-dioxus-business-workbench-and-single-diagnostic-authority.md) and [ADR 0042](../adr/0042-desktop-first-application-service-boundary.md).

The Business Workbench must not become a second diagnostic domain model. The rule is: reuse an existing type, and add a presentation type only for a gap listed here. A presentation type is a view over domain results and never computes a verdict.

## Candidate models against existing types

| Candidate | Existing types to reuse | Gap or decision |
|---|---|---|
| `ProductOverview` | `QualityAssessment` (`overall_verdict`, `domains`, `blockers`, `limitations`, `fix_first`), `PolicyEvaluation` (`outcome`, `violations`, `waived_findings`), `CrawlCoverage`, `StoredRun` | No product identity beyond the `application` string. A run view model that joins these is justified; its fields are all copied from the types on its left. |
| `QualityDomainAssessment` | `DomainAssessment`, `QualityDomain` (11 domains), `DomainVerdict` | Verdict vocabulary differs from the required one. See "Verdict vocabularies" below. |
| `ReleaseReadiness` | `PolicyEvaluation.outcome` (`AcceptanceOutcome`), `ReleaseReadinessAssessment` (`ReleaseReadinessState`, investigations only) | Two engine concepts already exist. The UI shows one of them and labels it. Needs a decision, not a new type. |
| `FindingDetails` | `Finding` (fingerprint, rule, category, evidence level, kind, severity, confidence, `evidence_refs`, remediation), `StoredFinding` | `StoredFinding` carries `evidence_refs`, but the store keeps only each reference's source and detail, not its excerpt, and `StoredFinding` has no fingerprint, category, evidence level or kind. A historical finding is therefore less detailed than a live one, and the UI must say so rather than infer the missing fields. |
| `EvidenceReference` | `EvidenceRef` (`EvidenceSource`, detail, optional excerpt) | None. |
| `CoverageAssessment` | `CrawlCoverage`, `StoredCoverage`, `ResourceCoverage`, `CoverageMatrix` (patrol) | `StoredCoverage` lacks `deadline_reached` and `cancelled_by_request`, so a stored partial run cannot say whether the clock or an operator stopped it. Align it with `CrawlCoverage`. |
| `InvestigationSummary` | `InvestigationReport`, `ExecutiveBrief`, `ReleaseReadinessAssessment`, `InvestigationEvent`, `DiagnosticEventPayload::{HypothesisProposed, HypothesisEvaluated, ...}` | None for milestone 1. Milestone 2 only. |
| `AuditProgress` | `DiagnosticEvent`, `DiagnosticEventPayload`, `CrawlProgressEvent`, `RunId` | The run lifecycle (`RunLifecycleState`: idle, running, cancelling, completed, partial, failed, cancelled, termination escalated) and collector rows live in `src/tui/state`. These are presentation state the GUI also needs. Lift the lifecycle enum and its transitions out of the TUI; do not copy them. |
| `AuditComparison` | `RegressionReport` (`diff_history`): new, persisting, resolved, unverified, changed findings, `not_comparable_reason` | `diff_history` takes `AuditReport`s from the JSON history file. Stored crawl runs have no comparison. Needs an engine function over `EvidenceStore` runs with explicit comparability rules. |
| `ProductHistory` | `StoredRun`, `EvidenceStore::runs`, `coverage`, `findings`, `systemic_issues`, `dwarf_totals` | The store holds no assessment or acceptance outcome per run. See "Stored runs" below. |
| `PortfolioOverview` | `PortfolioConfig`, `PortfolioPatrolReport` (`src/patrol/portfolio.rs`) | Milestone 4. Reuse before adding. |

## Verdict vocabularies

The engine already has three, and the required user-facing set is Passed, Failed, Insufficient evidence, Not evaluated and Execution error.

| Type | Values |
|---|---|
| `DomainVerdict` (per domain and overall) | `Pass`, `Fail`, `InsufficientEvidence`, `NotApplicable`, `Waived` |
| `AcceptanceOutcome` (policy gate) | `Pass`, `Fail`, `InsufficientEvidence`, `Error` |
| `ReleaseReadinessState` (investigation) | `NoBlockingFindingsWithinScope`, `MaterialConcerns`, `PotentialReleaseBlockers`, `InsufficientEvidence` |

Observations:

- Execution error exists at the acceptance level (`AcceptanceOutcome::Error`) but not per domain. A domain whose collector failed is currently `InsufficientEvidence`.
- `NotApplicable` (the domain does not apply) is not the same as "not evaluated" (it applies but was not run).
- None of them represents a cancelled run. Since cancellation was added to `check` and `scan`, a cancelled run has incomplete coverage, so it should read as insufficient evidence, but `evaluate_crawl_policy` is not told it was cancelled.
- `Waived` and the investigation readiness states have no counterpart in the required set. They are shown as they are, with their own labels.

## Stored runs

Resolved by schema version 9 (ADR 0041, point 10): verdicts are stored with the run. The text below records the problem it solved.

`assess_crawl_summary` and `evaluate_crawl_policy` take a `CrawlSummary`. The store keeps its parts (pages, findings, graph results, per-specialist totals, systemic issues, coverage) but offers no way to rebuild a `CrawlSummary` or read a stored assessment. A history view that recomputes verdicts from store reads would risk disagreeing with the live run, which breaks ADR 0041. Either the run's assessment and acceptance outcome are persisted with the run, or one function rebuilds the summary and a test proves the rebuilt assessment equals the live one.

## Retention differs by interface

Resolved (ADR 0041, point 8): Ratatui's live check, investigation and patrol are now recorded in the store like the CLI's, and a cancelled run records nothing. The MCP audit and scan tools remain side-effect free by design.

## Consequences for the plan

- Presentation types needed for milestone 1: a run view that joins existing results, a lifted run lifecycle, and the evidence join for findings. Nothing else.
- Engine work before the GUI relies on history: stored-run verdicts, store coverage fields, execution-error and not-evaluated per domain, a cancelled input to the acceptance evaluation.
- One decision: which readiness concept the product overview shows for scans and checks.
