# 0047. Workbench charts and motion

## Status

Accepted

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

8. The first charts are on a Dashboard screen that opens first. It shows a tile for each quality domain with the engine's verdict, bars of the findings by severity and bars of the worst themes. The policy outcome is a small line in the header and not the headline, because the Workbench is also used to follow running applications over time and not only to gate a release. Every tile and bar opens the Findings screen with the matching filter.
9. The only motion is a bar growing from zero when the screen opens, 180 ms, inside `@media (prefers-reduced-motion: no-preference)`. A test fails if an animation exists outside that block, lasts more than 200 ms or repeats, or if any transition exists.
10. Each chart's numbers are also in a table behind a "Show as table" control that is reachable from the keyboard. A domain that is not part of the run's verdicts says so in its tile.

11. The trend is two stacked column charts, findings by severity and domains by verdict, one column per run. Columns are the latest 12 runs that share the shown run's application, seed and crawl bounds and were recorded before it, taken from the 200 most recent. The order of the store, not the timestamp, orders them, because runs can share a second. Runs left out are counted once by their first difference. The comparison screen and the trend use the same identity rules.
12. A crawl that stopped early is marked partial with its page counts, and a run without verdicts is drawn as missing, never as zero. Fewer than two comparable runs give a note and no chart.
13. Hatching marks a verdict that is not a pass, so colour is not the only signal. Columns rise with a second keyframe, still within 200 ms and the motion block; the stylesheet test requires every keyframe to be inside that block.

## Consequences

- Charts are the second place after the tables where an interface could overstate a result, so each chart type has a test that an unknown value is drawn as unknown.
- Drawing SVG by hand is more code than a library and carries no new licence or supply-chain risk.
- Motion adds a rule the stylesheet test must enforce, and `prefers-reduced-motion` must be checked in each native webview.

## Status history

- Recorded reciprocal note: ADR 0047 decision 6 amends ADR 0044 decision 9 (state-change motion at most 200 ms, non-looping, disabled under `prefers-reduced-motion`). ADR 0044 now carries `Accepted (Amended by 0047)`.
