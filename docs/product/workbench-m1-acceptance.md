# Workbench milestone 1: demonstration, acceptance record and known limitations

This is a **demonstration** of the desktop Workbench. It is not production acceptance (ADR 0041,
decision 7). Nothing in the repository has been empirically validated against real applications
(`docs/roadmap.md`), and automated accessibility checks never prove WCAG or European Accessibility
Act conformance.

Recorded on 2026-12-10 at `develop` (original record did not pin a commit SHA) with `rustc 1.100.0` on macOS. Everything below says
whether a claim was checked by an automated test, by a dry run of the commands, or not checked.

## What milestone 1 shows

A desktop window over the same engine and the same evidence store as the `nzw` command line, with
nine screens:

| Screen | Shows |
| --- | --- |
| Dashboard | Where the shown run hurts: a tile per quality domain, findings by severity, the worst themes, and the change over comparable runs, under a written summary. |
| Overview | The latest run: release readiness, quality domains, critical and high findings, coverage, limitations. |
| Domains | Every quality domain with its verdict, finding counts and the engine's reason. |
| Findings | Every finding, filtered, ordered by a printed policy, with evidence, systemic clusters, waivers. |
| Evidence | The run, its domains, issues, findings, observations with source excerpts, and subresources. |
| History | The audited sites with their runs, one run opened at a time, and the comparison of two runs of one site. |
| Audit | Start a scan or a check, follow it, cancel it. |
| Tools | Which instruments (Chromium, Node.js, axe-core, Lighthouse, vnu, testssl.sh) can be used. |
| Brigade | Die Zwergenbrigade: the eleven Zwerge, what each answers for, and what each raised in the shown run. |

The window decides nothing. Verdicts, severities, readiness, comparisons and waivers come from the
engine, and a missing fact is shown as missing.

## Demonstration script

About fifteen minutes. The script was prepared against a local site so that it needs no network.

### Set up

1. Make a folder with three small pages. Give the home page an image without `alt`, and leave the
   contact page without a title and without a `lang` attribute:

   ```text
   index.html    <title>Demo shop</title>, <img src="/hero.png">, links to the other two pages
   about.html    <title>About</title>, <img src="/hero.png">
   contact.html  no <head> content at all
   hero.png      any small file
   ```

2. Serve it: `python3 -m http.server 8765 --bind 127.0.0.1` in that folder.
3. In a second terminal, in an empty working folder, record a first run with the command line. The
   desktop window reads the store the command line writes (`.nzw/evidence` in the working folder,
   or `NZW_EVIDENCE_DIR`):

   ```bash
   nzw scan http://127.0.0.1:8765/ --allow-private --max-pages 10 --max-depth 2
   ```

4. Fix the contact page (add a title, `lang`, `<meta charset>` and some text) and add an `alt` to
   the image. Record a second run with the same command. Do not change the page or depth bounds:
   runs with different bounds are refused by the comparison, which is part of the demonstration.
5. Open the Workbench from the same folder: `task desktop`.

### Walk through

1. **Overview.** Read the readiness verdict. It is the policy outcome, not a score, and there is
   no score. Point at a domain that reads *Not evaluated* or *Insufficient evidence* and say what
   that means: a gap in coverage, never a pass.
2. **Tools.** Show which instruments are installed. Say that a missing one lowers what an audit can
   establish and is reported as not evaluated. The Workbench does not install or bundle them.
3. **Domains.** Open the explanation of each verdict. Note the sentence beside accessibility: the
   automated checks do not prove conformance.
4. **Findings.** Filter by severity, then by domain, then by part of a rule id. Select a finding
   raised on several pages and read the *Systemic issue* note. Follow *Same rule elsewhere*. Open a
   finding with evidence and read the code window: the line number, the colour, the carets under
   the evidence and the engine's label. The order of the list is printed under it.
5. **Evidence.** Go down from the run to a domain, an issue, a finding and its observations, and
   read the provenance. Read *What the engine retains*, then the subresources table, and find an
   entry that reads *not observed*.
6. **History.** List the two runs and open the older one. Compare the older as baseline with the
   newer. Read the new, persistent and resolved lists, then try to compare a run with itself or
   in the wrong order and read the reasons the engine gives.
7. **Audit.** Start a scan of the demo site from the window (tick *Allow loopback and private
   addresses*), watch the progress, then start another and cancel it. A cancelled run records
   nothing, and the screen says so. Open History again: the new run is listed.

### Tear down

Stop the server. Delete the working folder if the evidence is not wanted.

## Acceptance record

The source brief for milestone 1 is not in this repository, so its section 10 could not be checked
item by item. This record checks what the repository does contain: the decisions of ADR 0041 and
ADR 0042, and the acceptance criteria of each milestone 1 task in the issue tracker. When the text
of section 10 is available, add its items to the second table.

Key to the *Checked by* column: **test** is an automated test that fails if the claim is false,
**dry run** is a command run by hand against the demo site above, **not checked** means no evidence
exists yet.

### Decisions of ADR 0041 and ADR 0042

| Decision | Claim | Checked by | Evidence |
| --- | --- | --- | --- |
| 0041.1 | One diagnostic authority. Library, CLI, MCP, Ratatui and the Workbench service agree on findings and verdicts. | test | `tests/interface_equivalence.rs`, 3 tests, green. |
| 0041.2 | The window does not collect, compute severity or readiness, or turn missing evidence into a pass. | test and review | Components take plain data from `nzw-contracts`. Rendering tests assert that a screen without a run claims nothing (`a_screen_without_a_run_claims_nothing`, `a_resource_that_was_never_acquired_shows_nothing_it_did_not_observe`). |
| 0041.3 | Cooperative cancellation is part of the run lifecycle. | test | `a_cancelled_run_stops_promptly_and_records_nothing` in `tests/application_service.rs`, and `a_scan_cancelled_from_the_screen_stops_and_records_nothing` in `nzw-desktop`. |
| 0041.5 | The verdict vocabulary comes from the engine and a missing result is never a pass. | test | `every_verdict_has_its_own_words_and_slug`, `a_badge_carries_its_verdict_in_text_and_in_a_data_attribute`, and `a_scan_that_acquires_nothing_is_an_execution_error_not_a_pass` in `tests/application_service.rs`. |
| 0041.7 | A working window is not production acceptance. | document | This page. |
| 0041.8 | A run from every interface is recorded in the store and a cancelled run is not. | test | `a_scan_is_followed_recorded_and_read_back`, `a_check_is_followed_recorded_and_read_back` and `a_cancelled_run_stops_promptly_and_records_nothing` in `tests/application_service.rs`. |
| 0041.9 | The overview shows the policy outcome as readiness, and a run never audited shows as not audited. | test | `the_shell_of_an_unaudited_product_says_so_and_offers_the_overview`. |
| 0041.10 | Stored verdicts read back unchanged, and a run without them says so. | test | `a_scan_is_followed_recorded_and_read_back` (the stored acceptance outcome is the one read back) and, in `nzw-ui`, `an_opened_run_without_verdicts_says_none_is_computed_afterwards`. |
| 0042.2 | The window talks to the engine through one typed service whose types carry no native handle. | test | `LocalWorkbench` and `nzw-contracts`. `cargo check -p nzw-contracts -p nzw-ui --target wasm32-unknown-unknown` passes. |
| 0042.5 | `nzw-ui` does not depend on the HTTP client, the store, process execution or the browser adapter. | test | The same `wasm32` check, which would fail on such a dependency. |
| 0042 | The native webview works on Linux and Windows. | **not checked** | See the checklist below. |

### Milestone 1 tasks

| Task | Criterion | Checked by | Evidence |
| --- | --- | --- | --- |
| Overview and shell | Starts, renders, shows the latest run. | test | `nzw-ui` rendering tests. The window itself was not opened by the author of this record. |
| Audit Workbench | Configure, follow live progress, cancel. | test | `a_check_started_from_the_screen_ends_recorded_with_a_verdict`, `a_scan_cancelled_from_the_screen_stops_and_records_nothing`, `a_refused_target_is_reported_before_anything_runs`. |
| Quality Domains | Every domain with verdict and reason. | test | `nzw-ui` `domains` tests. |
| Findings Explorer | Filter by severity, domain, rule and URL; stable identities; systemic clusters; affected resources; evidence; waivers; related findings; printed order. | test | `nzw-ui` `findings` tests, `a_waived_finding_is_marked_with_its_reason_and_the_filter_can_pick_it_or_skip_it`, `tests/application_service.rs` `a_waived_finding_is_marked_with_its_reason_and_the_rest_are_not`. *Affected resources* is met by the pages listed under *Same rule elsewhere*. |
| Evidence Explorer | Run to domain to issue to finding to observation to evidence to provenance; only what the engine retains; missing stated; pages that refer to each subresource. | test | `nzw-ui` `evidence` and `resources` tests, and `the_subresources_a_scan_found_are_read_back_with_what_was_observed`. Per-page collector status is not shown (see below). |
| Audit history | List and open runs, and show an older run's findings and evidence; compare only compatible runs and say why others are not; new, resolved and persistent. | test and dry run | `application::comparison` tests (nine) and `two_scans_of_the_same_site_compare_as_unchanged_and_a_different_bound_refuses_to_compare`. Dry run on the demo site: the second run showed 0 new, 53 persistent and 8 resolved findings, and both runs were listed. `the_explorers_follow_the_run_the_operator_chose_and_say_when_it_is_not_the_latest` in `nzw-desktop` covers choosing a run. |
| Tools | Status of the external instruments. | test and dry run | `every_instrument_is_listed_with_what_it_enables_and_what_to_do_when_it_is_missing`. Dry run: Chromium, Node.js, axe-core and Lighthouse ready, `vnu` and `testssl.sh` optional and missing. |
| Linux and Windows | The shell starts and renders there. | **not checked** | Tracked separately in `netzzwergenwacht-e34.2.8`; see the checklist below. |

### Gates at `develop`

| Gate | Result |
| --- | --- |
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --all-targets --locked -- -D warnings` | no issues |
| `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked` | clean |
| `cargo test --all-targets --locked` | 951 passed, 21 ignored |
| `cargo check -p nzw-contracts -p nzw-ui --target wasm32-unknown-unknown --locked` | clean |
| `task deny` | advisories, bans, licences and sources ok |
| `task machete` | no unused dependencies |

## Known limitations

These are known and are not hidden by the interface.

**Summary.** The Dashboard summary is written from templates and checked by unit and service tests for its order, its facts and the words it never uses. Its wording has not been tested with business readers, it is in English only, and the change it reports needs a previous run of the same application, seed and crawl limits.

**Trend.** The Dashboard trend draws only runs with the same application, seed and crawl bounds, at most 12 of the latest 200 in the store. It is checked by service and component tests, not on a long history from a real application.

**Not verified**

- Linux and Windows. The window was built and exercised on macOS only. The platform webview
  (WKWebView, WebView2, WebKitGTK) is a prerequisite and is not bundled.
- The window itself was not driven in this record. Screens were rendered to HTML in tests and,
  during development, to screenshots in a browser. Clicking, focus and keyboard behaviour in the
  native window are therefore untested by automation.
- Contrast and accessibility checks of the Workbench support, and do not prove, WCAG conformance.
  The text and control colours are checked against the four surfaces they can sit on. A screen
  reader pass was not made.

**What a screen cannot show because the engine does not keep it**

- Whole response headers, certificates, DOM trees and tool reports. The store keeps the
  observations findings cite and, when one was taken, a one-line source excerpt.
- Whether each collector succeeded on each page.
- Source excerpts and fingerprints for runs recorded before schema 10 and 11. Such a run shows its
  evidence without excerpts, and its waivers as a count without marks.
- The checks a specialist could not evaluate per rule. A comparison can only tell that a specialist
  had more checks unavailable, so a finding it cannot confirm is listed as unconfirmed.

**Export**

- The native save dialog and the saved files were not driven by automation. They are to be
  checked by hand on macOS, Linux (with the xdg portal) and Windows, together with the HTML report
  in a browser and printed.
- An export holds at most 2,000 findings and says when the run has more. A comparison is not
  exported.
- The Markdown file for an AI agent is checked by tests for its order, its fences and its budget
  and was sized on a small fixture site. It was not tried with an agent, so whether its guide
  changes what an agent does is not known, and the size an agent accepts depends on its model.

**Scope of the screens**

- Findings and Evidence show the latest run unless one is chosen in History. A chosen run is
  labelled as not the latest, and a new run returns the screens to the latest. History itself opens
  a run's summary and verdicts, and the two explorers show its findings and evidence.
- The Findings screen reads up to 2,000 findings and Evidence up to 5,000 subresources, and each
  says when a run holds more. A comparison reads up to 10,000 findings and refuses larger runs.
- Lists in a comparison show their first 100 entries.
- A finding is identified by its rule and page when runs are compared. Where a rule raised several
  findings on a page they are paired most severe first.
- The command palette exists as a component and no screen uses it. The keys `/` and `?` of ADR 0044
  are not wired.
- Investigations, hypotheses and patrols (milestone 2) have no screen. Agent conclusions do not
  appear.
- There is no 0 to 100 score, and none is planned without a measurement model (ADR 0016).

**Distribution**

- The Workbench does not install, update or bundle Chromium, Node.js, axe-core, Lighthouse, `vnu`
  or `testssl.sh`. They must be installed on the machine (milestone 3).
- No signed package or installer exists. The window is started from the repository with
  `task desktop`.
- ADR 0041, ADR 0042, and ADR 0044 to ADR 0048 are accepted. ADR 0043 (managed diagnostic runtime,
  milestone 3) and ADR 0049 (Markdown export for an AI agent) remain proposed.

## Checklist for Linux and Windows

Not done (tracked in `netzzwergenwacht-e34.2.8`). Run it on each platform, record the result in ADR 0042 and then tick the task.

1. Install the webview prerequisite: WebKitGTK (Linux) or the WebView2 runtime (Windows).
2. `cargo run --locked -p nzw-desktop` starts and a window opens without a panic.
3. The nine navigation tabs are visible, each with its icon, and the arrow keys move between them.
4. Text is set in Lato, identifiers in Commit Mono and the code window in Geist Mono (no fallback
   font).
5. The theme switch changes between system, dark and light.
6. Against the demo site: Tools lists the instruments, a scan starts, shows progress, cancels, and
   a finished scan appears in History.
7. Open Findings, Evidence and History as in the walk-through, and note anything that renders
   differently from macOS.
8. Record the platform, the webview version, the commit and every difference.
