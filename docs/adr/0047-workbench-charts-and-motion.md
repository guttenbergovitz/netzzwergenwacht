# 0047. Workbench charts and motion

## Status

Proposed

## Context

Business readers expect charts, and the Overview shows tables and text only. ADR 0041 forbids a 0 to 100 quality score without a measurement model. ADR 0044 decision 9 allows no decorative animation. The product owner asked on 2026-12-03 for an interactive dashboard with light animation and useful indicators.

## Decision

1. Charts show facts the engine recorded: verdicts per quality domain, findings by severity and theme, coverage of the crawl, and the change between comparable runs. They do not show a score, an average or a forecast.
2. A chart is drawn as inline SVG by `nzw-ui`, from plain data, with no charting dependency, so the crate still compiles for `wasm32`.
3. Colour is never the only signal. Every chart has the same numbers in a table that a screen reader can read, and every mark carries a text label.
4. A domain that was not evaluated, or whose evidence could not be collected, is drawn as exactly that, in its own state. It never fills a bar as passed.
5. A chart that compares runs draws only runs the engine found comparable (`LocalWorkbench::compare`).
6. Motion is allowed only to show a change of state: a value that changes, a section that opens. It lasts no longer than 200 ms, never loops, and is off under `prefers-reduced-motion`. A test checks that the stylesheet has no animation outside that rule.
7. Interaction follows the keyboard vocabulary of ADR 0044. Every mark that can be hovered can be reached and opened from the keyboard.

This decision amends ADR 0044 decision 9, and ADR 0044 should say so when both are accepted.

## Not yet decided

Which charts, and what a reader opens from each.

## Consequences

- Charts are the second place after the tables where an interface could overstate a result, so each chart type has a test that an unknown value is drawn as unknown.
- Drawing SVG by hand is more code than a library and carries no new licence or supply-chain risk.
- Motion adds a rule the stylesheet test must enforce, and `prefers-reduced-motion` must be checked in each native webview.
