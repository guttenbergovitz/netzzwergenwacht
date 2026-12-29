# 0045. Workbench export of a recorded run

## Status

Accepted

## Context

The desktop Workbench lists findings, evidence and comparisons, and it cannot write any of them out. A product manager who needs to pass a result on has to copy text from a window.

The command line renders `text`, `json`, `markdown`, `html`, `sarif`, `junit` and other formats, but from a live `AuditReport` or `CrawlSummary`. The evidence store keeps the parts of a run, and `docs/architecture/workbench-presentation-contracts.md` records that a stored run cannot be turned back into a `CrawlSummary`. An export of an earlier run therefore cannot reuse those renderers.

## Decision

1. An export is built by the application service from the same contract types the screens show (`FindingView`, `VerdictsView`, `CoverageView`, `ExcerptView` and the rest). It computes no verdict, severity or grouping of its own, and it never recomputes what the engine stored (ADR 0041).
2. Nothing is written without an explicit action by the operator, and only to a location the operator chose. The window never writes on its own.
3. An export states what it cannot say. It carries the run identifier, the time it was recorded, the application and the seed. It marks waived findings with their reason, says when the run holds more findings than were read, and says when a fact was not recorded. A missing fact is never an empty cell that reads as a result.
4. Text that comes from the audited application is cleaned as it is for the screens, and a format that can be opened in a spreadsheet neutralises cells that begin with a formula character.
5. An export of a chosen run or a filtered view says which, so a reader of the file cannot mistake a part for the whole.

6. The operator chooses the location in the platform's native save dialog, using `rfd`. The crate is already in the dependency tree at version 0.17.2 through `dioxus-desktop`, so a direct dependency of `nzw-desktop` adds no crate and no licence that `cargo deny` has not already passed. The application service returns the bytes and a suggested file name, which can be tested without a window. Only `nzw-desktop` opens the dialog and writes the file, and a cancelled dialog writes nothing and says so.

7. Three formats: CSV for a spreadsheet (findings only, one per row, the scope and any cut stated in columns because a spreadsheet reads every row as data), JSON for tools (the run in full, serialised from the contract types so the two cannot drift) and a self-contained HTML report for people (no script and no external resource, printable to PDF).
8. An export holds the whole run or exactly what the Findings screen shows after its filters. One implementation of the filter, in `nzw-contracts`, serves both, and a filtered file names its filters.

9. A fourth format, Markdown for an AI agent, is decided in ADR 0049.

## Not decided

Whether a comparison of two runs is exported, and the themes of ADR 0046, which a later change adds to the export on purpose.

## Consequences

- The export reads from one place, so a screen and its export cannot disagree.
- Every field added to a view must be added to the export on purpose, and a test per format fails when they drift.
- Writing files is new attack surface on the desktop host. The location is chosen by the operator, and the host, not `nzw-ui`, performs the write, so the shared UI keeps compiling for `wasm32`.
- The dialog is native code that the tests cannot drive. Its behaviour on macOS, Linux and Windows is checked by hand, with the portal on Linux, and recorded with the other platform checks (ADR 0042).

## Status history

- Status history clarification: the drafting note `Not decided: themes` in the body predates theme export support. Themes are now available in export filtering via `theme` on the report filter (`crates/nzw-contracts/src/filter.rs`) and under ADR 0046/ADR 0049.
