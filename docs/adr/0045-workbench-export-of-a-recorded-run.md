# 0045. Workbench export of a recorded run

## Status

Proposed

## Context

The desktop Workbench lists findings, evidence and comparisons, and it cannot write any of them out. A product manager who needs to pass a result on has to copy text from a window.

The command line renders `text`, `json`, `markdown`, `html`, `sarif`, `junit` and other formats, but from a live `AuditReport` or `CrawlSummary`. The evidence store keeps the parts of a run, and `docs/architecture/workbench-presentation-contracts.md` records that a stored run cannot be turned back into a `CrawlSummary`. An export of an earlier run therefore cannot reuse those renderers.

## Decision

1. An export is built by the application service from the same contract types the screens show (`FindingView`, `VerdictsView`, `CoverageView`, `ExcerptView` and the rest). It computes no verdict, severity or grouping of its own, and it never recomputes what the engine stored (ADR 0041).
2. Nothing is written without an explicit action by the operator, and only to a location the operator chose. The window never writes on its own.
3. An export states what it cannot say. It carries the run identifier, the time it was recorded, the application and the seed. It marks waived findings with their reason, says when the run holds more findings than were read, and says when a fact was not recorded. A missing fact is never an empty cell that reads as a result.
4. Text that comes from the audited application is cleaned as it is for the screens, and a format that can be opened in a spreadsheet neutralises cells that begin with a formula character.
5. An export of a chosen run or a filtered view says which, so a reader of the file cannot mistake a part for the whole.

## Not yet decided

The formats (a spreadsheet-friendly one, a machine-readable one, a document for people), the way the operator chooses a location (a native dialog may need a new dependency, which needs its own review), and whether a comparison is exported with the run.

## Consequences

- The export reads from one place, so a screen and its export cannot disagree.
- Every field added to a view must be added to the export on purpose, and a test per format fails when they drift.
- Writing files is new attack surface on the desktop host. The location is chosen by the operator, and the host, not `nzw-ui`, performs the write, so the shared UI keeps compiling for `wasm32`.
