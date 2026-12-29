# Changelog

All notable changes to NetzZwergenWacht are documented in this file.

## Versioning

This project follows [Semantic Versioning](https://semver.org). While the major version is `0`,
the public contract — the CLI surface, the `AuditReport` JSON schema, the evidence store format,
and the TOML configuration model — may still change incompatibly between minor versions. Such
changes are recorded under a `### Breaking Changes` heading in the relevant release section.
Pre-release tags (`-alpha.N`, `-beta.N`) mark builds that have not passed empirical validation.

## [Unreleased] - `develop`

### Breaking Changes

- Custom model endpoints (`NZW_LLM_BASE_URL` override or `base_url` in model config) must use `https` or loopback-only `http` and never receive provider default keys (`NZW_LLM_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` fallback chain) unless an explicit `api_key_env` or endpoint-scoped session credential is configured. Setting `NZW_LLM_BASE_URL` together only with a default env API key now fails with a configuration-scope error instead of forwarding the key.
- `nzw probe` probe files must now name credential environment variables starting with `NZW_PROBE_` in `value_env` (so a probe file cannot read unrelated secrets like `AWS_SECRET_ACCESS_KEY`), and plain `http` probe origins are allowed only to loopback or private addresses even with `--allow-private` (public addresses always need `https`).
- Serialised `AuditReport` and `EvidenceSnapshot` JSON no longer include `http.body_text` (raw page bodies are not retained by default per ADR 0021 and ADR 0028; bodies stay in memory for analysis, and reloaded snapshots report body-dependent offline checks as `Unavailable` rather than empty passes). `Set-Cookie` header values are redacted to `name=<redacted>` when collected and in every `HttpHeader` JSON serialisation (attributes and cookie names are preserved). Sensitive query parameter values are redacted and URL fragments removed in serialised target, redirect and final URLs and evidence excerpt locations. Older reports containing `body_text` or raw cookies still deserialise.

### Added

- `nzw probe <file>` tests whether one identity can read a resource of another (ADR 0051). It is active, reads its scope from the file, sends only `GET` requests and takes credentials only from environment variables. The rules `sec.access.cross_identity_read` and `sec.access.anonymous_read` and the evidence source `probe_exchange` are new. Older versions cannot read a report that contains this source. An optional `[refusal]` table in the probe file declares `auth_path_prefixes` (same-origin sign-in redirect targets, inspected from `Location` without following them) and `body_markers` (exact refusal strings on `200` pages); rate limits and WAF/browser challenges abort the pass as `Inconclusive` with `rate_limited` or `challenge_observed` reasons (supersedes ADR 0058).
- A handbook at https://guttenbergovitz.github.io/netzzwergenwacht/, built with Zola from `docs-site/`. `CONFIG.md` and the guides in `docs/user-guide/` moved there. The command and rule reference pages are generated from the code and checked by tests.
- The Evidence Explorer says which pages refer to each subresource, at most 20 per resource, with credentials and sensitive query values redacted. `ResourceView` gains `referring_pages` and `referring_pages_truncated`.
- Non-gating `task lint:ratchet` task for counting candidate Clippy lints before enforcing them.

### Changed

- `CachedProviderRouter::from_routing` no longer attaches an ambient `from_env()` model fallback to dwarfs whose configured route failed to resolve (ADR 0024 no silent substitution; explicit `set_fallback` remains for deliberate callers). Cloud-parity AI interpretation findings now carry fixed `Low` severity and `Low` confidence, computed non-empty fingerprints, advisory evidence details rather than measurement-like locators, and prompts with redacted URLs and escaped closing delimiters.
- Patrol LLM escalation (`KommandantZwerg` and specialists) is now explicit opt-in: `PatrolBudget.allow_ai_escalation` defaults to `false` and `nzw patrol` gains `--ai`; ambient `NZW_LLM_API_KEY` alone no longer sends page evidence to a language model.
- Roadmap and product positioning re-scoped under ADR 0061: NZW remains a standalone tool with episodic local patrols, optionally invocable by an external orchestrator (such as Ravner) for deep periodic audits; multi-tenant web/auth/central-store and platform scheduling/alerting scopes move out of NZW core to the orchestrator.
- Engineering standards tightened: `clippy::allow_attributes` is denied in favour of `#[expect(lint, reason = "...")]`, `cargo-deny` bans `openssl-sys` to keep the TLS stack on pure `rustls`, and `AGENTS.md` and `docs/conventions.md` record handoff verification, documentation-sync and chat-style rules.

### Fixed

- Hypothesis proposal and evaluation prompts strip closing envelope tags from every untrusted context field (previously four fields such as browser timeline and rendered content were interpolated raw) and redact URLs. Patrol specialist consultations no longer put page-derived anomaly summaries into the system prompt and wrap user evidence fields in an escaped envelope. Nonce-based framing remains proposed in ADR 0052.
- Active probe evaluation (`nzw probe`) now requires declared `refusal.body_markers` to be absent on both positive controls; a refusal string that also appears on ordinary owner or peer pages is treated as non-distinctive (`Inconclusive` with `InconclusiveReason::MarkerNotDistinctive`) instead of being reported as `Enforced`.
- Finding theme ordering breaks ties with equal worst severity and finding count alphabetically by theme label, matching the documented ordering policy.
- Model providers store API keys in zeroizing buffers and redact reflected API key strings from provider error messages; connection tests and model discovery apply `NZW_LLM_BASE_URL` before credential resolution so session credentials never follow an environment endpoint override.
- A patrol whose seed fetch failed or whose page fetches failed is never marked `is_quiet_patrol` and never extends `healthy_streak`, and failed runs no longer overwrite the retained healthy baseline, latest report or per-page `latest_report` in patrol memory.
- `nzw diff` no longer exits with `0` when it compared nothing: reports of different targets, an audit that failed to collect the target and a cancelled current audit now exit with `2` and say why.
- The TLS probe connects to the address the HTTP request reached, not to the first resolved one. A host whose first address does not answer, such as `localhost` resolving to `::1` first, no longer loses its protocol version and cipher suite.
- `TargetPolicy::PublicOnly` now also blocks the RFC 8215 local-use NAT64 prefix `64:ff9b:1::/48` in `is_forbidden_ip`.
- The headless browser `public_only` `Fetch` guard (`cdp_harness.js`) now blocks hex-form IPv4-mapped IPv6 hosts (such as `[::ffff:7f00:1]`) and `64:ff9b:1::/48`, matches `is_forbidden_ip` segment for segment, blocks requests when its DNS lookup fails instead of letting Chromium resolve unchecked, and no longer caches "allowed" DNS verdicts across requests. A test in `src/adapters/browser/tests.rs` checks Rust/JS parity and the CDP path on live Chromium.

## [0.4.0-alpha.1] - 2026-12-04

### Breaking Changes

- `DomainVerdict` gains `not_evaluated` and `execution_error` in every JSON report that carries a quality assessment (`overall_verdict` and each domain's `verdict`). A domain whose checks were all skipped or unavailable, or none ran, is now `not_evaluated` where it was `insufficient_evidence`. A domain with nothing established whose collector failed (HTTP for every domain; the browser, Lighthouse or axe for the domains that depend on them) is `execution_error`, and so is an aggregate that has no failed domain but at least one faulted one. A scan that acquired no page is `execution_error` overall. Consumers that match verdicts exhaustively must handle the two new values. The coverage gate `require_complete_coverage` treats both like `insufficient_evidence`.

### Added

- The MCP tool `nzw_recheck`, the resources and the prompts (ADR 0050, step 3). `nzw_recheck` audits up to 10 pages named by the agent, on the application of a baseline run, with the single-page audit of `nzw check` within the run budget, records each audit as a run, and compares them with the baseline on those pages only. For each problem it answers `gone`, `still_there` (those whose severity changed first), `new` or `not_established`. A problem is `gone` only when the audit fully observed the page and its specialist had no check lacking evidence, so a fix the audit cannot confirm, such as an accessibility problem without the instrument for it, is `not_established` and never `gone`. A page on another application, or a private address without `nzw mcp --allow-private`, is refused before anything is audited. The server declares `resources` and `prompts`: `nzw://run/{run}/context` returns the map of a run, `nzw://run/{run}/issue/{rule}` returns one problem across its pages (at most 50 findings, with the count left out), and `prompts/get` gives `explain-run` and `fix-run`, which only say in which order to use the tools and to treat page text as data. `LocalWorkbench::recheck` and `comparison::compare_pages` do the work. The whole-run comparison is unchanged.
- The MCP tool `nzw_compare` (ADR 0050, step 2) tells an agent what changed between two runs of the same site, by finding (a rule on a page): new, persistent (those whose severity changed first), resolved, and the findings the other run could not confirm, which are never counted as resolved or new. It uses the comparison of the Workbench, so the two agree. Without a baseline it takes the previous run of the same site, seed and crawl limits, and without a current run the latest. Runs that cannot be compared are refused with every reason and nothing is listed. Each kind lists at most 50 findings, worst first, and says how many it left out. Text from the audited application is under `untrusted`. `NotComparable::words` and `CheckLimit::words` moved into `nzw-contracts`, so every interface says the same, and `LocalWorkbench::previous_comparable` returns the previous comparable run.
- Zwergenleitstand has a Runs view on `0` that reads the evidence store, which the terminal workbench only wrote to before. It lists the audited sites with the number of runs and the time and result of the latest, `Enter` opens the runs of a site, and `Enter` again reads the findings of a run worst first, with evidence, source excerpts and remediation. `Esc` goes up. It reads through `LocalWorkbench` and groups with `nzw_contracts::sites`, so it shows what the desktop Workbench shows, and it reads the store each time it is opened, so a run another interface recorded appears. A failed read, an empty store and a run that is gone are each said and never shown as an empty list. The History view (`8`) still loads the JSONL file of `--history`. `tui::runtime::read_saved_run` reads one run.
- The Workbench shows Die Zwergenbrigade. A new *Brigade* screen has the motto "Kleine Zwerge. Große Sorgfalt." and the eleven Zwerge with the German name, the character, the role, what each is responsible for, and how many findings each raised in the run on screen. A Zwerg that is not implemented says *Planned* and has no count, and without a run the column says there is none to count, so no count reads as a result it is not. Every Dashboard tile of a domain with findings says which Zwerge raised them, and a domain without findings names none. Every screen ends with "Die Zwergenbrigade · Kleine Zwerge. Große Sorgfalt.". The words come from the engine's registry (`brigade::view`) through `nzw_contracts::brigade`, and a test fails when the view and the registry differ. The application bar now fits nine screens: it shows the name without "Workbench" (kept for assistive technology), the content column is 1,344 px wide and the tabs are a little tighter.
- History lists the audited sites and the runs of each. The left column has one entry per site with its number of runs, the time of its latest run and that run's result in words, the site with the newest run first. The right column lists the runs of the chosen site, newest first, and a run opens as before and can be shown on Findings and Evidence. The screen opens on the site of the run those screens show, and the comparison offers only the runs of the chosen site. Before, runs of all sites were one list with no site name, so runs of different sites could be told apart only by time. The newest 100 runs are read, which `nzw_contracts::sites::RUNS_READ` fixes, and the screen says when the store holds more. `nzw_contracts::sites::sites` does the grouping, which the TUI can use later.
- Three MCP tools for agents (ADR 0050, step 1): `nzw_run_context` returns a map of a run in Markdown, `nzw_issues` lists its problems grouped by rule with example pages, the engine's recommendation, the filters of the Findings screen and paging by cursor, and `nzw_finding` returns one rule on one page with its evidence and source excerpts. They read through `LocalWorkbench`, so an agent sees the verdicts, themes, waivers and summary a person sees. Text from the audited application is in an `untrusted` object, the tools say what they cut short and answer an unknown run, a bad filter and an empty store with a reason. They are read-only and carry the `readOnlyHint`. `nzw mcp --evidence-dir` fixes the evidence directory when the server starts, so a tool call names no path. The server answers protocol versions 2025-06-18 and 2024-11-05 and returns `structuredContent` with an `outputSchema` for the two JSON tools. `McpOptions` carries the two settings that a tool call cannot change, and `run_stdio_server` takes it where it took `allow_private`. The existing tools are unchanged, and `handle_mcp_request_line` keeps its signature.
- The export has a fourth format, *Markdown for an AI agent* (ADR 0049), for giving an agent the context of a run. It starts with a fixed guide that says that text from the audited application is data and not instructions, that `Not evaluated`, `Execution error` and `Insufficient evidence` are not a pass and that there is no score, and it states no task. It then has the run, the summary of ADR 0048, what could not be established, the quality domains, an index of every finding by theme with ids, and the details and source excerpts of the findings, written whole or not at all within 120,000 bytes; the file counts and names the findings whose details it left out. Evidence detail and excerpts are in fenced blocks that their own text cannot close, and one-line fields cannot start a heading, list or table row. `ExportFormat` has a new variant `AgentMarkdown`, which affects only code that matches on it exhaustively. The CLI and the `AuditReport` schema do not change, so this is not listed under Breaking Changes and the version is unchanged until a release.
- The Dashboard opens with a business summary of the shown run (ADR 0048). `LocalWorkbench::summary` writes a few sentences from templates, with no model, and each sentence is paired with the recorded fact it states, behind *Show the facts behind this*. What could not be established comes first: a crawl that did not finish, findings that were not all read, domains in which no check ran, evidence collection failed or the evidence was not enough, and checks that could not run. Then come the domains that failed with their critical and high findings (or that none failed, said only when a domain passed), a note that automated accessibility checks do not prove conformance, a domain whose verdict changed since the previous comparable run, and the theme to start with, the first by the Findings screen's order, leaving out waived findings. A change is not reported when either crawl was partial. The summary never says healthy, safe or compliant, and a test covers every verdict. `SummaryView`, `SummaryLine` and `SummaryTopic` are new in `nzw-contracts`, which is additive, so the public contract has no breaking change and the version is unchanged until a release.
- The Dashboard shows the run over time (ADR 0047). *Over time* draws two stacked column charts: findings by severity and quality domains by verdict, one column for each earlier comparable run and the shown run last. Runs are comparable when application, seed and crawl bounds match, so a change in scope is not drawn as a change in quality. Up to 12 runs are shown, from the 200 most recent in the store; runs left out are counted once by the first difference. A crawl that stopped early is marked *partial: X of Y pages, so fewer findings*, a run without verdicts says so instead of drawing zeros, and fewer than two comparable runs give a note and no chart. A column chooses that run. Columns rise for 200 ms or less under `prefers-reduced-motion: no-preference`, and a hatch pattern, not colour alone, marks what is not a pass. `LocalWorkbench::trend` and `EvidenceStore::trend_basis` read the runs, and the comparison and the trend share one `AuditIdentity`.
- The Dashboard (`nzw-ui::dashboard`, `nzw-ui::charts`), the first screen. It shows the run the Findings and Evidence screens show: a tile for each quality domain with the engine's verdict, its counts and the checks that did not run (a domain that is not part of the run's verdicts says so), the findings by severity and the worst eight themes as bars drawn as inline SVG, a header with the run, coverage and a small policy line, and a "Show as table" control under each chart with the same numbers. Tiles and bars open the Findings screen narrowed by the matching filter. The only motion is a bar growing for 180 ms under `prefers-reduced-motion: no-preference`, and the stylesheet test now fails for any other animation, a longer one, a repeating one or a transition. `FindingsData` carries the run's verdicts and coverage. The trend over time is a separate step.
- Findings are grouped by theme (ADR 0046). The engine places each rule in one of 23 themes, or in `Other`, by the first two parts of its identifier (`analysis::themes::theme_for_rule`), and `FindingView` carries the theme. The Findings screen has a Themes panel that lists the themes of the findings the other filters let through with their findings, pages and worst severity, in a printed order, and a theme narrows the list. The filter, and so an export of what the screen shows, carries the theme. The rule catalogue test fails for a declared rule that no theme claims and for a theme no rule reaches, and a service test checks that the counts of the themes add up to the findings.
- The Findings screen exports a recorded run (ADR 0045). The operator picks a format (CSV, JSON or an HTML report) and whether the file holds the whole run or what the filters show, and saves it through the native save dialog (`rfd`, already in the dependency tree through `dioxus-desktop`, so no crate is added). `LocalWorkbench::export` builds the file from the contract views and returns its bytes and a safe name; the host alone opens the dialog and writes. Every file says which run it holds, how many of how many findings, the filters, when the run holds more findings than were read and when it did not record waivers. The CSV neutralises cells that begin like a formula and carries these facts in columns, the JSON is serialised from the contract types, and the HTML has no script or external resource and escapes all text from the audited application. The findings filter moved into `nzw-contracts`, so the screen and the export share one `admits`, and the words for verdicts and severities, `stop_cause` and `format_utc` moved there with it.
- A test cancels `EvidenceStore::record_crawl` after every possible number of polls, as an audit deadline does, and requires each run to be either whole or absent, both at once and after the store is reopened, and a cut run to be recordable again. Changing the write to commit the run row early makes it fail.
- The Findings and Evidence screens can show an older run. Opening a run in History offers *Show its findings and evidence*, both screens then say that the run is not the latest and offer *Show the latest run*, and a new run returns them to the latest. A chosen run that is no longer in the store is reported, not replaced by the latest.
- `docs/product/workbench-m1-acceptance.md`: the milestone 1 demonstration script, an acceptance record that names the test or dry run behind each claim and marks what was not checked, the known limitations, and a checklist for Linux and Windows. It states that the demonstration is not production acceptance.
- The Evidence Explorer shows the subresources of a run (`nzw-ui::resources`): a tally of each kind by how acquisition ended and a table of status, URL, response status, type, size, cache headers and error, filtered by kind. A fact the response did not show reads "not observed", and a body cut at the byte cap is a lower bound. `LocalWorkbench::resources` reads them with the text of the audited server cleaned, `EvidenceStore::resources_up_to` reads successive windows (`resources_page` takes an offset), and the windowing is shared with findings. Which pages refer to a resource is not shown yet.
- The Findings screen marks the findings an active waiver suppressed, shows the waiver's reason and end, and has a Waivers filter. `PolicyEvaluation` now records each waived finding with the waiver that covered it (`waived`), and the evidence store (schema 11) keeps each finding's fingerprint, so a waived finding is matched by rule, page and fingerprint. `FindingView` gains `waiver`, and `LocalWorkbench::all_findings` says whether the run recorded which findings were waived (`waivers_recorded`). A run evaluated before this has a count and no list, and is shown as before: the count, no marks and no filter.
- The History screen (`nzw-ui::history`) lists the recorded runs, opens one with its coverage, verdict, policy outcome and quality domains, and compares two. `LocalWorkbench::compare` makes the comparison over the evidence store. It refuses to compare runs that audited different applications or seeds, crawled under different bounds, were chosen in the wrong order or are too large to read, and gives every reason. Otherwise a finding is identified by its rule and page and is new, persistent (with its change of severity) or resolved only when the other run could have seen it. A finding on a page the other run did not fully observe, or for a specialist with more checks unavailable there, is listed as unverified or as not checked before, never as resolved or new. `EvidenceStore::comparison_basis` supplies the bounds, the fully observed pages and the unavailable checks of a run.
- The Evidence Explorer (`nzw-ui::evidence`), a new Evidence screen. It discloses one level at a time: the run with its provenance, the quality domains that have findings, the issues in a domain (one rule across pages), the findings of an issue, and for one finding its observations (source, what was observed, source excerpt in a code window) with provenance (run, recorded time, page, finding identity, rule, specialist, domain, sources). A breadcrumb leads back up, and a click or `Enter` goes down. The first level states what the store retains: the observations findings cite, counted by source, and not whole headers, certificates, DOM trees or tool reports. A finding without a recorded observation says so. Resource metadata is not shown yet. `SelectList` now activates on click as well as on `Enter`, and `FindingsData` carries the run summary.
- Source excerpts in findings. The evidence store (schema 10) keeps the `EvidenceExcerpt` an evidence reference was raised from, which was built during an audit and then lost; older runs read as having none. `EvidenceView` gains `excerpt` (location, line, column, snippet, highlighted span, label, help). The service cleans the text of the audited page the way the terminal workbench does (control and bidirectional characters removed, credentials in the location redacted) and drops the highlighted span when cleaning changed the snippet, so it can never point at other text. The Findings screen shows each excerpt in a code window (`nzw-ui::code`): location with line and column, line number, colour for tags, attributes, header names, CSS properties, strings, numbers and comments, the evidence underlined with a row of carets and the engine's label, and its help. The colouring is a small tokeniser for the shapes seen in excerpts, chosen by the evidence source and the shape of the snippet; it never rejects or alters text. The window is set in Geist Mono, which is used nowhere else (ADR 0044).
- The Tools screen (`nzw-ui::tools`) shows which instruments the engine drives can be used on this machine (Chromium, Node.js, axe-core, Lighthouse, vnu, testssl.sh), with what each enables, what was observed and what to do about a missing one. `LocalWorkbench::tools` returns them as `ToolView`s. `nzw doctor` now also checks `vnu` and `testssl.sh` (`NZW_VNU_BIN`, `NZW_TESTSSL_BIN`; optional, never blocking), and `doctor::instrument_checks` is the single place that decides whether an instrument is usable. The terminal workbench's System view lists every instrument with the doctor's status and hint instead of its own detection, which called the accessibility audit available whenever Chromium and Node.js were present even without the `axe` CLI.
- The Findings Explorer (`nzw-ui::findings`), a new Findings screen. It lists every finding of the latest run, filtered by severity, quality domain, rule and URL, in an order the screen prints (severity, confidence, pages affected by the rule, rule, URL, position). Each finding shows its identity (page and position), the engine's severity, confidence and domain, its evidence references and remediation, a note when its rule was raised on two or more pages, and links to the same rule elsewhere and to other findings on the page. A run that has more findings than the 2,000 read says the list is not complete. Waivers are only known per run, so the screen states how many findings they suppressed and does not mark any single finding. `FindingView` gains `finding_index` and `domain`, which the engine assigns with `domain_for_rule`.
- Lucide line icons (`nzw-ui::icons`, ISC, drawn inline at 1.5 px) in the navigation, the theme switch, the Start and Cancel buttons and the verdict badges. Icons repeat the words and are hidden from assistive technology.
- `docs/user-guide/workbench.md`, and a README that covers the desktop Workbench, the workspace crates, the status of this pre-release, the current gates (`task wasm`, `task nextest`, `task deny`, `task machete`, `task desktop:check`) and the Workbench's known limitations.
- The Domains screen (`nzw-ui::domains`) shows every quality domain of the latest run with its verdict, finding counts, checks that did not run and the engine's reason, a tally of domains by verdict, and a plain explanation of what each verdict means. A domain whose checks never ran reads "Not evaluated" and one whose evidence could not be collected reads "Execution error"; neither is dressed as a pass. There is no score, and the accessibility row carries the caveat that automated checks cannot prove WCAG or European Accessibility Act conformance. The overview's domain table is now a short summary that points to it.
- The Workbench can start, follow and cancel an audit. The new Audit screen (`nzw-ui::audit`) takes an address, a choice between scanning an application and checking one page, the page and depth budgets for a scan (validated: 1 to 10,000 pages, depth 0 to 20) and whether loopback and private addresses are allowed. The desktop host starts the run through the local application service and feeds its events back; the screen shows the lifecycle in words, progress, warnings, a Cancel button that is only available while the run can be cancelled, and how the run ended: recorded (with its verdict and policy outcome), cancelled with nothing recorded, or not recorded with the reason. A refused target is shown as an alert before anything runs. The overview refreshes when a run ends.
- `task desktop` opens the desktop Workbench over the evidence store `nzw` writes (`EVIDENCE_DIR=<dir>` to use another).
- The Workbench shell and product overview. `nzw-desktop` now hosts `nzw_ui::Shell` over the local application service and reads the evidence store the `nzw` command line writes (`.nzw/evidence`, or `NZW_EVIDENCE_DIR`). The overview (`nzw-ui::overview`) shows the latest recorded run as recorded: application, seed, last run and time, the policy outcome with its violations, the overall and per-domain verdicts with their rationale, the critical and high findings, page counts and why the crawl ended, the known limitations and blockers, and a statement that no comparison with an earlier audit exists yet. A product that was never audited reads "Not audited" and shows no verdict; an unreadable store claims nothing; a run recorded without verdicts or a stop cause says so. `LocalWorkbench::overview` and `OverviewView` supply the data.
- The Workbench design system in `nzw-ui` (ADR 0044): `theme::stylesheet()` generates the CSS from the checked colour roles for the dark and light variants (following the system, with an explicit override through `data-theme`), embeds Lato for interface text and Commit Mono for identifiers (SIL Open Font License, licences shipped in `assets/fonts`; first drafted with Geist Mono) so no network is needed, and keeps every corner square, nothing shadowed, nothing animated and focus always visible. Tests enforce each of those rules and fail when the colours drift from the vendored `assets/palette.json` (theme 2.1.0, `d06d47d`). Base components: `Panel`, `Button`, `TextInput`, `Table`, `Tabs`, `SelectList`, `CommandPalette` and `ThemeSwitch`, with roles and visible labels, driven by the terminal workbench's key vocabulary (`j`/`k`, arrows, `g`/`G`, `Enter`, `Escape`, `/`, `?`) through the pure functions of `nav`; while typing, only keys that cannot be text act. The shell shows the theme switch.
- `nzw-ui::palette`: the Workbench's colour roles for the dark and light variants of the Guttenbergovitz theme, each checked against the four surfaces it can sit on (4.5:1 for text, 3:1 for a control boundary). Where a raw theme token falls short (`fg_dark`, the status colours, `accents.blue`, `ui.border`), the role is derived from it by moving only the lightness; tests verify the thresholds, the preserved hue, and that each derivation is still needed. The proposal to add these roles to the theme is guttenbergovitz-theme#14.
- `application::LocalWorkbench`, the Workbench's local application service: `start` a scan or a check, follow its `RunEvent`s (lifecycle, progress, warnings, a final `Finished`), `cancel` it, and read back `runs`, `run` and `findings`. Runs go through the shared orchestration, are recorded in the evidence store with the verdicts and the policy acceptance outcome they were given, and read back unchanged. A cancelled run records nothing, and reading never creates the database. Requests, responses and events are serialisable `nzw-contracts::workbench` types, so an interface that cannot link the engine can use them. `Severity`, `Confidence` and `AcceptanceOutcome` moved to `nzw-contracts` (re-exported under their old paths), `RunLifecycleState` is now serialisable, and `EvidenceStore::run` reads one run. The equivalence test now includes the service.
- Workbench crates: `nzw-ui` (shared Dioxus components, compiles for `wasm32`, depends only on `nzw-contracts` and Dioxus) and `nzw-desktop` (native host that opens the shell). The shell says that no audit has been run and explains the five verdicts in words. `task wasm` and a CI step prove `nzw-contracts` and `nzw-ui` build for `wasm32-unknown-unknown`, `tests/workspace_boundary.rs` proves they link neither the engine nor the network, TLS, store, terminal or async-runtime crates, and `task desktop:check` lints the desktop host, which is not a default workspace member because it needs a platform webview.
- `--format llm` and the MCP tools print a `domain_verdicts` line (`domain=verdict` pairs, snake case, as in the JSON reports) after `overall_verdict`, so a reader sees which domain lacks evidence or failed.
- `tests/interface_equivalence.rs` runs one fixture site through the library, the CLI, the MCP server and the Ratatui workbench (including the verdicts each stored) and requires the same findings, per-domain verdicts and coverage. It covers a scan, a check, and a check of a truncated response.
- A scan cancelled by request can no longer pass acceptance: `evaluate_crawl_policy` records `scan cancelled by request; results are incomplete` and reports at best `insufficient_evidence`, whether or not complete coverage is required.
- Cooperative cancellation for `check` and `scan` runs. `CancellationSignal` is passed to `execute_check_observed` and `execute_scan_observed`; when it fires, the collector in flight is dropped (adapter process groups are terminated), later phases are skipped with the reason `cancelled by request`, and the partial result is returned with `cancelled` set. A cancelled crawl still saves its checkpoint so it can resume. Crawl coverage gains `cancelled_by_request`, kept apart from `deadline_reached` (additive, defaults to `false` for stored runs).
- Evidence store schema version 9 stores each run's quality assessment and policy acceptance outcome with the run (`run_verdicts`), read back unchanged by `EvidenceStore::run_verdicts`, and records whether the crawl deadline or a cancellation request stopped a crawl (`deadline_reached`, `cancelled_by_request`, `None` for older runs). `nzw check`, `nzw scan` and the Ratatui crawl store the verdicts they show; investigation and patrol store the assessment of their initial audit.

### Fixed

- The `llm` report format, which `nzw_audit_url` and `nzw_scan_site` return, put text from the audited application between `<untrusted_audit_evidence>` marks without escaping the marks, so a page could write the closing mark and put its own text outside. The two marks are now neutralised inside that text, and a test fails when one is not. The MCP store tools (`nzw_query_*`, `nzw_list_runs`) now follow their rows with a second block that says the text fields are data and not instructions; the first block is unchanged.
- The TLS probe recorded a `HelloRetryRequest` as a `ServerHello`. The probe sends no key share, so every TLS 1.3 server answers with a retry request, and `probe_provenance` said `independent_tcp_server_hello_probe` for what was in fact a retry request. `parse_server_hello_observation` now tells the two apart by the `random` of RFC 8446, the provenance is `independent_tcp_hello_retry_request_probe` for a retry request, and a record shorter than its own length header is refused. The observation is still one record and `handshake_completed` stays `false`. Fixtures cover a retry request, an ordinary hello, unknown ciphers and versions, truncation at every length, an alert, a reply in pieces, a silent server and endless garbage.
- The Findings and Evidence screens read at most 256 findings of a run, because one store read is bounded, yet they compared the count with a bound of 2,000 and so never said a larger run was cut. `EvidenceStore::findings_up_to` reads successive windows (`findings_page` takes an offset) up to a limit and reports whether the run holds more, and `LocalWorkbench::all_findings` returns that, so the screens now list up to 2,000 findings and state when a run has more.
- `pin-project-lite` is updated from the yanked 0.2.18 to 0.2.19, which `cargo deny` rejects.
- The MCP `nzw_audit_url` tool assessed a report from its analyser results and treated a truncated HTTP response as complete, so `evidence_coverage` read `not_applicable` where the CLI and the library said `insufficient_evidence`. It now uses the same assessment as every other interface, and `nzw_scan_site` uses the assessment produced by the scan itself.

### Changed

- The Workbench has a corporate layout and a typographic scale (ADR 0044). One sticky application bar holds the name, the screens and the colour switch (icons only below 1,180 px, with the words kept for assistive technology and as tooltips), and the content sits in a column of at most 1,280 px that lines up with it. Body text is 15 px, panel titles 16 px with a hairline under them, labels 12 px in capitals, the summary 17 px, and spacing follows 4, 8, 12, 16, 24 and 32 px. Every button, field and select is 34 px high. Table headings are small capitals, and a row lights up under the pointer. The Dashboard shows the run as a strip of five facts, the severity chart beside the themes, and the two trend charts side by side. A domain that is not part of the run's verdicts is a dashed tile, and bar labels keep the name on one line and the counts under it. The findings list leads each line with its severity in words and a coloured marker, the filters sit on one row, and Themes and Export moved under the list and the finding. The audit form puts the kind of run and its limits on one row, and History marks each run with its verdict. A test fails for a style declaration that has lost its rule, which had silently removed the rule for square corners while a check for words in the text still passed.
- The repository is now a Cargo workspace. The engine crate keeps its name, paths and the `nzw` binary; `version`, `edition`, `rust-version`, `license`, `repository` and the lint set are shared through `[workspace.package]` and `[workspace.lints]`, so a release bumps one version. A new crate, `nzw-contracts`, holds the serialisable types an interface needs and compiles for `wasm32`: the run lifecycle (`run_lifecycle`) and the verdict vocabulary (`DomainVerdict`, `QualityDomain`, `aggregate_verdict`). The engine re-exports them under their original paths. The terminal-status mapping of the lifecycle is now the function `tui::state::operational_status`.
- The documentation of `CrawlSummary.pages` and the `CrawlCoverage` counters now states their relationships: `pages` lists every discovered URL with one outcome (so it exceeds the page budget when a crawl was cut), `analysed_urls` includes reused pages and never exceeds `max_pages`, `fetched_urls` counts only pages fetched afresh, and `cancelled_urls` is a subset of `skipped_budget_urls`. The relationships are now tested for cut, complete, cancelled and warm scans. No behaviour changed.
- The run lifecycle (`RunLifecycleState`) and its transition rules moved out of the Ratatui state into `run_lifecycle` as a pure state machine (`LifecycleEvent`, `RunLifecycleState::on`, `can_cancel`, `is_active`, `is_finished`), so other interfaces share the same rules. The workbench behaves as before, and `tui::RunLifecycleState` still resolves.
- The Ratatui workbench now records its live deterministic check, investigation and patrol in the evidence store, as `nzw check`, `nzw investigate` and `nzw patrol` do (check runs use the id scheme `tui-check-<seconds>-<nanoseconds>`). Retention shares the run's deadline through `RunDeadline`, so the audit gets the budget minus the finalisation reserve. A run that cannot be recorded finishes as partially completed, says why, and carries the reason in the report's `store_error`. A cancelled run records nothing.
- Cancelling a Ratatui `check` or reconnaissance crawl now stops the engine. Previously the run kept going until it completed and the result was then discarded. A cancelled reconnaissance crawl is not recorded as a finished run.

## [0.3.0-alpha.1] - 2026-12-01

### Breaking Changes

- `check`, `patrol` and `investigate` now fail with exit code 2 when their evidence cannot be written to the evidence store, as `scan` already did. The JSON reports (`AuditReport`, `PatrolReport`, `InvestigationReport`) carry the reason in a new optional `store_error` field, and the `check` policy gate lists it as a violation. Previously the failure was silently ignored.

### Fixed

- Warm scans reuse validated evidence for every unchanged page instead of at most 256. The cache was loaded with a 256-row cap and no ordering, so on a 1,000-page site 255 pages revalidated and the rest were fetched again. Validators are now loaded for up to the page budget, and each page's cached evidence is read from the store only when that page is acquired, so the cache is no longer held in memory as a whole. On a 1,000-page and a 10,000-page loopback site, 999 and 9,999 pages revalidated with `304`. The warm run was barely faster (1.8 s against 1.7 s, 22.8 s against 24.8 s), because persisting the run still dominates.
- Compressed CSS and JavaScript are now decoded before inspection. Resources are requested with `Accept-Encoding` and decompression is left to the collector, but subresource samples were never decoded, so for gzip, Brotli, zstd or deflate responses every content signal read compressed bytes: CSS `@import`, fonts and ES module dependencies were not discovered, source map references were missed, and random brace bytes could be reported as `str.resources.css_unbalanced_braces`. An undecodable sample is now not inspected at all.
- Whole-file resource checks no longer judge a truncated sample. The inspected sample is the first 64 KiB on the wire, so a larger stylesheet was cut mid-rule and reported as having unbalanced braces, and a `@font-face` before the cut with `font-display` after it was reported as missing the descriptor. An extra closing brace is still reported; an open block, a missing descriptor and a missing source map comment now leave `str.resources.css_unbalanced_braces`, `perf.resources.missing_font_display` and the source map rule skipped instead of passed.
- ES module dependencies are found in minified bundles (`import{a}from"./a.js";import"./b.js"`). The previous line-based scan only saw statements at the start of a line with spaces around `from`; it also no longer reads `import` inside strings or comments as a dependency.
- A crawl with a large page budget could stop at about half of it on a wide site: the frontier was capped at 4,096 queued URLs, and a rejected discovery was lost. The cap is now four times the page budget up to 262,144; a 10,000-page tree that analysed 5,100 pages now analyses all 10,000.
- `nzw scan --no-auto-instruments --strategy rendered` now renders. `--no-auto-instruments` used to override any explicit `--strategy` with HTTP-only crawling; it now only changes the default.
- The workbench's reconnaissance crawl and the MCP `nzw_scan_site` tool now run the same scan as `nzw scan`: one deadline with a finalisation reserve, rule selection, and for the workbench also the conditional-request cache and crawl checkpoint. Workbench scans are therefore resumable and reuse validated evidence; their evidence write is bounded by the audit deadline. The MCP tool still reads and writes nothing on disk.
- The workbench's deterministic check and the MCP `nzw_audit_url` tool now run the same audit as `nzw check`. The workbench previously gave each enabled instrument (browser, Lighthouse, axe) the whole audit timeout, so a run could last several times its budget, and skipped origin probes; MCP skipped CAA lookups and the shared deadline.
- Cached page evidence is reused only under the program version and response size cap that produced it. Previously a scan with a smaller `max_response_bytes` reused an analysis of the full body, and an upgrade that changed rule logic without bumping the cache rules version reused the old analysis. Existing caches are invalidated once by this change.
- Scan acceptance gives every page finding its stable fingerprint, so fingerprint-scoped waivers now match page findings (they previously compared against an empty value and never matched). Application-level (graph) findings are no longer attributed to the seed URL: a waiver scoped to the seed page no longer waives site-wide findings, and graph findings can be waived by their own fingerprint. Scan JSON gains `fingerprint` on each page finding.
- A scan that reached its audit deadline no longer risks losing everything it collected: the crawl bounds its own checkpoint I/O and origin probes, so it is no longer wrapped in a timeout that replaced the result with an empty summary. Origin probes previously ignored elapsed time and could keep a 300 ms scan running for about two seconds. `coverage.deadline_reached` states when coverage is partial because of the deadline.
- `check`, `patrol` and `investigate` bound evidence persistence by the audit deadline, with a small finalisation reserve inside it. The evidence store now yields between rows, so the deadline can interrupt a large write; before, a 5,100-page write ran about 2.3 s past a 5 s deadline (see `docs/evaluation/crawl-scale.md`). CPU-bound analysis after acquisition is still not interrupted by the deadline.
- Cancelling an external instrument (for example on the audit deadline) kills its whole process group, so grandchildren such as a browser no longer outlive the audit.
- A completed crawl keeps its checkpoint until its final run has been recorded, so an interruption between the two steps can no longer lose both. Checkpoint read and write failures are reported as recovery errors instead of budget exhaustion.

- Evidence store run listings break same-second ties by insertion order. Previously a partial scan and its resumption recorded in the same second could be listed in random order, so "latest run" could return the partial run.

- A Long Animation Frames observer that reported no measurement was recorded as a pass; it is now `Unavailable`.
- Soft-404 summaries print a missing confirmation status as `none` instead of `0`.
- A failed read of the evidence store schema version is reported instead of being treated as version 0.
- Poisoned locks in the crawl HTTP cache no longer silently disable per-host backoff.
- An unreadable crawl checkpoint is reported through a progress event and a warning instead of being treated as absent; store-open failures during cache and checkpoint set-up are logged.

### Changed

- Clippy now warns on `redundant_clone`, `rc_buffer`, `str_to_string` and `or_fun_call`, and the toolchain adds `rust-src`. Four redundant clones and thirteen eager `"unobserved".to_owned()` fallbacks were removed. `std::thread::sleep` is a disallowed method.
- Agent tooling: new `nzw-rust-idioms` skill, Serena wiring, and `task nextest` and `task machete`.
- A crawl no longer keeps each page's HTML body after analysing it, neither in memory nor in the warm-scan cache; only the analysis results were ever read back. On 2,000 loopback pages of about 50 KiB each, the evidence store shrank from 208 MiB to 108 MiB and peak memory from about 1.1 GiB to about 0.6 GiB.
- Writing a scan to the evidence store prepares each insert once per run instead of compiling the SQL for every row. On a 4,000-page loopback scan this cut persistence time by about 25 percent and process CPU time by about 18 percent (three runs each, see `docs/evaluation/crawl-scale.md`).

- The security analyser no longer parses the HTML body a second time or lowercases a copy of it, which cuts bytes allocated by about 30 percent for a source-only audit (measured, see `docs/evaluation/allocation-profile.md`). The cross-origin refresh indicator now considers only the first `<meta http-equiv="refresh">`.

- The MCP server rejects requests that declare a JSON-RPC version other than `2.0` (error `-32600`); requests that omit `jsonrpc` are still accepted. This removes the last `#[allow(dead_code)]` on the request type.

- Aligned Rust identifiers and documentation with en-GB (`VisualArtefactEvidence`, `query_visual_artefacts`, `initialise_state`, `centred_rect`). Wire names are unchanged: the serialised field `visual_artifacts`, the agent tool name `query_visual_artifacts`, the model JSON key `visual_artifacts_cited` and the `artifacts` key of the query page keep their spelling through `#[serde(rename)]`, and a test pins the field.

- Renumbered the link-reachability ADR from 0033 to 0040 (0033 stays the Turso evidence store ADR, which ADR 0032 and the architecture notes cite). Corrected the roadmap's offline query tool count to 23 and added `tests/docs_consistency.rs`, which checks ADR numbers, the tool count and the evidence category count against the code.

- Split every production source file above 1,500 lines (the largest is now 1,467) into focused modules, moved 35 inline test modules into sibling files, and moved the 1,400-line browser CDP harness script into `cdp_harness.js`. Public paths are unchanged through re-exports; the unit test count (435) and all results are unchanged.

- Collector status in `AuditReport.level2_collectors` is typed (`Level2Collector`, `CollectorState`) and `VerifyFindingOutput.status` is `VerificationStatus`. Serialised JSON is unchanged (`snake_case` strings) and a test pins it.

- `RuleId` now hides its representation: construct it with `RuleId::new` and read it with `as_str()`. Constants are stored without allocating. The serialised form is still the plain string.

- Added `deny.toml`, `task deny` and a `supply-chain` CI job (advisories, licences, bans, sources), documented the dependency policy in `docs/conventions.md`, and pinned `turso` with `=` because it is a pre-release behind the evidence store.

- Replaced `Result<_, String>` with typed errors at module boundaries: `AdapterError`, `CollectionError`, `SourceUnavailable`, `IgnoreFileError`, `CredentialError`, `PersistError`, `ProviderError`, `SynthesisError`, `PortfolioError` and `TuiError`. Display text is unchanged. `TuiError::Cancelled` and `TuiError::NoInvestigationModel` let callers and tests match on the cause. Errors still cross the TUI action boundary as operator-visible text.

- Split the 2,700-line `main.rs` into `cli::{args, output, exit, admin, scan, check, batch, patrol, investigate, report, tui}`. Subcommands are now clap `Args` structs and `main` only parses and dispatches. Command-line grammar, output and exit codes are unchanged (help text verified identical for every subcommand). Scan rendering is a pure function (`cli::output::render_scan`).

- Persisted page validators are exposed as `discovery::HttpValidators { etag, last_modified }` instead of an unnamed `(Option<String>, Option<String>)` tuple.

- Replaced the `crawl_and_cluster_with_*` entry-point ladder with `discovery::CrawlRequest` and `discovery::crawl`. `crawl_and_cluster` remains as shorthand; the unused `_with_validators`, `_with_cache`, `_with_strategy`, `_with_persistence` and `_with_progress` variants are removed.

- Corrected the documented rule count to 296 and added `tests/rule_catalogue.rs`, which fails when rule identifiers are duplicated, malformed or undeclared, or when the published count drifts from the code.

- Raised the minimum supported Rust version to 1.100 and pinned the toolchain in `rust-toolchain.toml`. CI builds on the pinned toolchain and runs a non-blocking `stable` canary job.
- Adopted `Option::map_or_default` and `Result::map_or_default` in place of `map(..).unwrap_or_default()` (new clippy `map_unwrap_or` findings under the 1.100 MSRV).

## [0.2.0-alpha.1] - 2026-11-27

### `cargo`-Style Source Excerpts (`EvidenceExcerpt`)
- Added optional `EvidenceExcerpt` (`location`, `line`, `column`, `snippet`, `highlight_start`, `highlight_len`, `label`, `help`) to `EvidenceRef` (`src/domain.rs`) with backwards-compatible `#[serde(default, skip_serializing_if = "Option::is_none")]`.
- Added deterministic `enrich_evidence_excerpts` (`src/analysis/excerpt.rs`, wired into `analysis::run_all_with_events`) covering all 11 `EvidenceSource` variants (`HttpHeaders`, `HttpBody`, `HttpStatus`, `HttpFinalUrl`, `HttpRedirectChain`, `HttpTiming`, `TlsCertificate`, `BrowserRuntime`, `LighthouseReport`, `AxeReport`, `VisualLayout`) and extended HTML element/attribute patterns.
- Preserved representative excerpts on systemic crawl clusters (`src/tui/state.rs`) and rendered `cargo`-style diagnostic blocks in both `4:Findings` and `5:Evidence` (`src/tui/views.rs`).

### Zwergenleitstand Dashboard, EAA Signals & Evidence Explorer
- Added `Overview` **Verified Check Pass-Rate**, **Domain Scoreboard** (`PASS / FAIL / INSUFF`), measured **Lighthouse Performance** score, and **EAA / WCAG 2.1 AA / EN 301 549** automated signal matrix (`src/tui/state.rs`, `src/tui/views.rs`) with explicit non-compliance-proof disclaimers.
- Added interactive **Executive Domain Brief** overlay (`Enter` on `1:Overview`, `Enter` to open specialist-filtered `4:Findings`, `b` for `2:Brigade`, `Esc` to close) and English domain labels alongside German dwarf names.
- Differentiated all 19 `EvidenceCategory` tabs in `5:Evidence` for crawl and offline `AuditReport` mode, added `Esc` return from `5:Evidence` to `4:Findings`, and added self-contained HTML report export (`e`).

### Expanded Deterministic & Browser Checks
- Added native WCAG 2.1 contrast check without `axe`, dead CTA link detection, scroll-locked page detection, localhost/`.local` URL leak detection, debug header/source map/`robots.txt` conflict/`og:url` checks, and portfolio HTML/SARIF export (`-o`/`--output`).

### Filter History-Only Tools in `nzw investigate` (2026-11-24)
- Excluded `inspect_previous_findings` and `verify_finding` from `propose_hypothesis` tool advertisement in `run_investigation_with_specialists` (`src/investigation/mod.rs`) when no baseline history is attached, preventing wasted `KommandantZwerg` turns.

### OpenCode Go `x-opencode-session` Header (2026-11-24)
- Attached `x-opencode-session` (from `OPENCODE_SESSION_ID` or `nzw-<pid>`) via `rig-core` `.http_client(...)` when `base_url` targets `opencode.ai` (`src/intelligence/mod.rs`).

### OpenCode Go (`OPENCODE_API_KEY`) Auto-Detection & `.nzw/` Ignore (2026-11-24)
- Updated `RigCompletionProvider::from_env` and `from_model_spec` (`src/intelligence/mod.rs`) to auto-detect `OPENCODE_API_KEY` (defaulting to `https://opencode.ai/zen/go/v1` when `NZW_LLM_API_KEY` is unset) and honour explicit `api_key_env` without falling back to `OPENAI_API_KEY`.
- Added `.nzw/` to `.gitignore`.

### Shared Evidence & Collaborative Reasoning via Specialist Re-Consultation (2026-11-24)
- Added `consult_specialist:<DwarfId>` tool for `KommandantZwerg` to re-consult domain specialists during investigation with full evidence context (findings, hypotheses, prior contributions).
- Implemented `consult_specialist_during_investigation` (`src/investigation/mod.rs`) building comprehensive evidence summaries from `InvestigationContext` for specialist prompts.
- Specialist consultations now execute requested tools (`inspect_security_posture`, etc.) and incorporate findings as evidence, returning actual `AnalyserResult`s rather than pure LLM opinions.
- Reject unstructured specialist responses to enforce evidence-based reasoning.
- Updated `kommandant_hypothesis_prompt` (`src/investigation/prompts.rs`) to advertise consultation tools and explain their usage for domain-specific interpretation.
- Added test `kommandant_consults_specialist_with_full_context` verifying specialist tool execution during consultation and evidence incorporation.

### Collaborative Specialist Tool Execution & Kommandant Handoff (2026-11-24)
- Added `SpecialistOutput` (`confirmed_observations`, `evidence_refs`, `remaining_uncertainty`, `requested_tool`, `recommendation`) and tool execution via `run_specialist_tool_on_snapshot` (`src/investigation/mod.rs`, `src/patrol/mod.rs`).
- Added `run_investigation_with_specialists` (`src/investigation/mod.rs`) so `KommandantZwerg` receives structured `SpecialistContribution`s and tool findings from delegated specialists.
- Updated `run_portfolio_patrol` (`src/patrol/portfolio.rs`, `src/main.rs`) to accept `ProviderRouter` for full per-dwarf model routing in portfolio mode.

### Patrol Resource Governor, Multi-Specialist Per-Dwarf Delegation & Scale Test Fix (2026-11-24)
- Bounded `KommandantZwerg` escalation by the remaining patrol wall-clock deadline (`src/patrol/mod.rs`), capped `conditional_checks` and re-inspections within `max_pages`, and marked conditional `304`/ETag revalidation as `EvidenceFreshness::HttpRepresentationOnly` (`src/patrol/memory.rs`).
- Added `ProviderRouter`, `CachedProviderRouter` (`src/intelligence/mod.rs`), `SpecialistDelegation`, and `run_patrol_with_router` (`src/patrol/mod.rs`, wired into `nzw patrol` in `src/main.rs`) to delegate top anomalies to distinct per-dwarf models.
- Strengthened `tests/patrol_scale_eval.rs` to assert full coverage of all 12 distinct template families (`assert_eq!(templates_covered.len(), 12)`).

### Large-Scale Sampling Evaluation, Anti-Starvation & CLI `--config` Routing (2026-11-24)
- Added anti-starvation cap in `plan_returning_patrol` (`src/patrol/sampling.rs`) reserving at least 20% of `max_pages` for `RecentlyChanged` and `RotatingExploration`.
- Wired `--config <FILE>` and `RigProviderRouter` (`[models]`) into `nzw patrol` (`src/main.rs`).
- Added `tests/patrol_scale_eval.rs` evaluating `build_sampling_plan` across 2,000 URLs, 8 locales, and 12 template families.

### Rig-Native Providers & Per-Dwarf Model Routing (2026-11-24)
- Replaced the custom raw `reqwest` OpenAI HTTP client in `src/intelligence/mod.rs` with `RigCompletionProvider` backed by `rig-core` (`openai::CompletionsClient`, `anthropic::Client`, `ollama::Client`).
- Added `ProviderKind`, `ModelSpec`, and `ModelRoutingConfig` (`[models.default]`, `kommandant`, `specialist`, `dokumentation`, `dwarfs.<id>`) in `src/config.rs`, plus `RigProviderRouter` in `src/intelligence/mod.rs`.

### P0/P1 Patrol Integrity, Conditional Re-Inspection & Atomic Memory (2026-11-24)
- Re-inspect changed `reused_urls` candidates immediately during the same patrol when conditional HTTP returns `ChangedOrUnverifiable` (`src/patrol/mod.rs`).
- Prevented `is_quiet_patrol` from being `true` when unverified reused candidates, budget exhaustion, or memory load errors exist; preserved full sitemap `discovered_urls` in `ApplicationMap`; enforced shared `exec_budget.audit_timeout` deadline across patrol loops.
- Made `save_memory` atomic via `.tmp` write + `fs::rename` (`src/patrol/memory.rs`) and surfaced `memory_load_error` on `PatrolReport`.

### Conditional HTTP Reuse Verification (2026-11-24)
- Added `collection::check_if_unchanged` (`If-None-Match` / `If-Modified-Since` conditional `GET`) in `src/collection.rs`.
- Updated `run_patrol` (`src/patrol/mod.rs`) so `reused_page_count` and `PatrolResourceLedger::reused_observations` only count pages verified unchanged via `304 Not Modified` or matching `ETag`, recording `conditional_checks` and surfacing unverified candidates in `CoverageMatrix::limitations`.

### Patrol Subpage Diffing, Template Stratification & Targeted Escalation (2026-11-24)
- Stored `latest_report`, `etag`, and `last_modified` per `RememberedPage` (`src/patrol/memory.rs`) and diffed every inspected subpage against its prior report (`src/patrol/mod.rs`).
- Added template-family stratification and oldest-inspected-first `RotatingExploration` in `src/patrol/sampling.rs`.
- Directed `KommandantZwerg` escalation at the actual anomalous `affected_url`, surfaced `memory_save_error` on `PatrolReport`, and added `discovery_requests` and `investigation_tool_calls` to `PatrolResourceLedger`.

### Patrol Resource Ledger & `nzw report` Command (2026-11-24)
- Added `PatrolResourceLedger` (`http_requests`, `browser_sessions`, `llm_requests`, `reused_observations`, `duration_ms`) to `PatrolReport` (`src/patrol/mod.rs`).
- Added `nzw report <file>` (`--format text|json|markdown`, `--audience`) to present stored Patrol, Investigation, or Audit reports (`src/main.rs`).

### `robots.txt` Sitemap Discovery & Quiet-Patrol Evaluation (2026-11-24)
- Added `parse_robots_sitemaps` and `/robots.txt` `Sitemap:` fallback in `seed_sitemap_urls` (`src/discovery/mod.rs`).
- Added `quiet_patrol_spends_zero_llm_calls_when_unchanged` evaluation test (`tests/patrol_eval.rs`).

### Versioned Prompt Contracts, Coverage Matrix & Markdown Patrol Reports (2026-11-24)
- Added `src/investigation/prompts.rs` (`kommandant-v1`, `specialist-v1`, `dokumentation-v1`) and wired versioned prompt contracts into `KommandantZwerg` (`src/investigation/mod.rs`).
- Added `CoverageMatrix` and `render_patrol_markdown` (`src/patrol/mod.rs`) plus `--audience` on `nzw patrol --format markdown` (`src/main.rs`).

### Portfolio Patrols, Selective Level 2 Execution & SQLite ADR (2026-11-24)
- Added ADR [0009](docs/adr/0009-patrol-persistence-and-sqlite-migration.md) documenting the patrol persistence evaluation and SQLite migration triggers.
- Added `src/patrol/portfolio.rs` (`PortfolioConfig`, `ApplicationCriticality`, `run_portfolio_patrol`) with criticality ordering, `Semaphore`-bounded concurrency, and isolated per-application failure handling.
- Added `--targets <applications.toml>` and `--browser` (`PatrolBudget::enable_level2`) to `nzw patrol` (`src/main.rs`, `src/patrol/mod.rs`).

### Autonomous Web Quality Patrol Foundation (2026-11-24)
- Added ADRs [0007](docs/adr/0007-autonomous-patrol-architecture.md) and [0008](docs/adr/0008-rig-and-nzw-responsibility-boundary.md) and updated `docs/product/vision-and-strategy.md` for `nzw patrol`.
- Extended `src/discovery/mod.rs` with `<sitemapindex>` child sitemap traversal, `LocaleVariant` / `detect_locale` (language + market), and `template_fingerprint`.
- Added `src/patrol/` (`memory.rs`, `sampling.rs`, `mod.rs`) with `ApplicationMemory`, `SamplingPlan` (`SelectionReason`, `DiagnosticDepth`, healthy page reuse + rotating exploration), `PatrolAnomaly` detection, selective `KommandantZwerg` escalation, and change-oriented `PatrolReport`.
- Added `nzw patrol <url>` CLI command (`src/main.rs`) and `tests/patrol_eval.rs` verifying two consecutive patrols.

### Adapter TargetPolicy Propagation (2026-11-24)
- Added `run_browser_with_policy` (`src/adapters/browser.rs`) and `run_lighthouse_with_policy` / `build_lighthouse_chrome_flags` (`src/adapters/lighthouse.rs`), propagating `TargetPolicy` from `run_check` (`src/main.rs`) instead of hardcoding `public_only`.

### Measurement Provenance on Browser & Lighthouse Evidence (2026-11-24)
- Added `MeasurementProvenance` (`viewport`, `throttling_profile`, `origin`, `captured_at`) to `BrowserEvidence` and `LighthouseMetrics` (`src/domain.rs`), populated by `CDP_HARNESS_JS` (`src/adapters/browser.rs`) and `parse_lighthouse_json` (`src/adapters/lighthouse.rs`).

### Level 2 Collector Policy Gates & Structured AI JSON Output (2026-11-24)
- Added `Level2CollectorStatus` and `AuditReport::level2_collectors` (`src/analysis/mod.rs`), plus `PolicyConfig::require_collectors` gating in `config::evaluate_policy` (`src/config.rs`).
- Added optional `AuditReport::ai_synthesis` (`AiSynthesis` with `JsonSchema`) and populated it in `nzw check --format json --ai` (`src/main.rs`).

### Shared Audit Budget & Browser Partial Load Semantics (2026-11-24)
- Enforced a shared `audit_timeout` deadline across `collect_http` and Level 2 adapters (`lighthouse`, `browser`, `axe`) in `run_check` (`src/main.rs`), skipping remaining adapters when exhausted.
- Recorded `load_timed_out` in `CDP_HARNESS_JS` and added `parse_browser_outcome` (`src/adapters/browser.rs`) to emit `CollectorOutcome::Partial` with a warning when `Page.loadEventFired` times out.

### Sitemap Crawl Integration & Verification Tools (2026-11-24)
- Wired `/sitemap.xml` discovery and `prioritise_representative_urls` into `discovery::crawl_and_cluster`.
- Added `InspectPreviousFindingsTool` (`inspect_previous_findings`) and `VerifyFindingTool` (`verify_finding`) as `rig-core` `PortableTool`s in `src/investigation/tools.rs`.

### Sitemap Discovery, Representative Sampling & Evidence Gap Tracking (2026-11-24)
- Added `parse_sitemap_urls` and `prioritise_representative_urls` in `src/discovery/mod.rs` to prioritise journey-critical pages over legal boilerplate.
- Added `missing_evidence` tracking on `DiagnosticHypothesis` in `src/investigation/mod.rs`.

### CDP Subresource Policy, Process-Group Cleanup & Reintroduced History Tracking (2026-11-24)
- Enforced Chromium CDP `Fetch.enable` subresource SSRF/private-IP blocking under `PublicOnly` in `src/adapters/browser.rs`.
- Added Unix process-group isolation (`process_group(0)`) and `kill -9 -<pgid>` termination in `src/adapters/mod.rs`.
- Added `persistence::diff_history` to detect `reintroduced_findings` across multi-run history, plus `--events` flag on `nzw investigate`.

### Prove the Brigade — Slices A–E (2026-11-24)
- **Slice A (`fix/slice-a-trustworthy-execution`)**: Removed unconditional `--no-sandbox` from Lighthouse and Chromium adapters (ADR 0006), introduced `Origin` & `InvestigationScope` enforcing complete `(scheme, host, port)` boundaries, stabilised page-level fingerprints (`host + path + rule_id`), added `not_comparable_reason` and `changed_findings` to `persistence::diff_reports`, and aligned `nzw investigate` exit codes (`0`/`1`/`2`).
- **Slice B (`feat/slice-b-collaborative-diagnosis`)**: Refactored `src/investigation/` into `events.rs`, `reporting.rs`, `tools.rs`, and `mod.rs`; added `inspect_page_performance` (`LeistungsZwerg`), `inspect_document_structure` (`StrukturZwerg`), and `inspect_security_posture` (`SicherheitsZwerg`) `rig-core` `PortableTool`s; added `SpecialistContribution` and `InvestigationEvent` tracing.
- **Slice C (`feat/slice-c-stakeholder-reporting`)**: Separated `recurrence_confidence` vs `shared_cause_confidence` and `SystemicClassification` in `src/discovery/mod.rs`; added `RolePerspective` and `--audience pm|po|cto|technical` to `nzw investigate`.
- **Slice D (`feat/slice-d-zwergenpruefstand`)**: Added `fixtures/zwergenpruefstand/` ground-truth benchmark fixtures (including remediation variant) and `tests/zwergenpruefstand_eval.rs` comparing Mode A (single-URL deterministic) vs Mode C (multi-turn agentic with real HTTP crawl).

### Release Readiness Assessment & Markdown Stakeholder Reports (Milestone D) (2026-11-24)
- Added `ReleaseReadinessState` and `ReleaseReadinessAssessment` to `InvestigationReport` (`src/investigation/mod.rs`).
- Added `render_markdown_report` and `--format markdown` CLI support for `nzw investigate` and `nzw verify`.

### Crawl Tool Integration & Remediation Verification (`nzw verify`) (2026-11-24)
- Added `CrawlAndClusterTool` (`crawl_and_cluster_site`) as a `rig-core` `PortableTool` in `src/investigation/tools.rs`, surfacing `discovered_pages` and `systemic_issues` in `InvestigationReport` and `ExecutiveBrief`.
- Added `nzw verify --baseline <path> <url>` CLI subcommand in `src/main.rs` distinguishing `resolved`, `persisting`, `unverified`, and `new` findings.

### Adaptive Crawling & Systemic Issue Clustering (Milestone C) (2026-11-24)
- Added `src/discovery/mod.rs` (`CrawlBudget`, `DiscoveredPage`, `PageType`, `PageCrawlStatus`, `SystemicIssue`, `discover_same_origin_links`, `classify_page`, `cluster_systemic_issues`, `crawl_and_cluster`).
- Extended `DocumentObservations` (`src/analysis/document.rs`) to capture `link_hrefs` in the single HTML5 pass.

### Milestone A Foundation Defect Fixes (2026-11-24)
- Fixed false historical resolutions in `persistence::diff_reports` by classifying skipped/unavailable baseline rules as `unverified_findings`.
- Capped external adapter stdout/stderr buffers at 16 MiB in `adapters::run_bounded_command`.
- Redacted `api_key` in `OpenAiCompatibleProvider`'s `Debug` impl, stream-capped LLM HTTP responses at 1 MiB, validated `related_rules`, and removed mid-JSON prompt truncation in `src/intelligence/mod.rs`.
- Marked `CollectorOutcome::Skipped` HTTP outcomes as policy violations in `config::evaluate_policy`.

### Multi-Turn Investigation Hardening, `rig-core` Integration & Stakeholder Briefs (2026-11-24)
- Integrated `rig-core` (`0.42.0`, MSRV `1.88`) with typed `PortableTool` implementations (`InspectBrowserRuntimeTool`, `InspectRenderedAccessibilityTool`) in `src/investigation/tools.rs`.
- Fixed P0/P1 defects in `src/investigation/mod.rs`: deterministic `Inconclusive` enforcement when follow-up tools fail, `analyse_axe_only` avoiding empty-HTML re-analysis, remaining wall-clock budget propagation, unique `InvestigationId` generation, rule-ID verification, split `supporting_evidence`/`contradictory_evidence`, and full `snapshot` preservation.
- Upgraded `run_investigation` to a bounded multi-turn loop and added `ExecutiveBrief` + `RemediationTask` outputs on `InvestigationReport`.

### Agentic Investigation Proof of Concept (Milestone B) (2026-11-24)
- Added `src/investigation/mod.rs` (`InvestigationContext`, `InvestigationBudget`, `BudgetLedger`, `DiagnosticHypothesis`, `LiveDiagnosticBackend`, `run_investigation`) implementing the `KommandantZwerg` hypothesis-driven diagnostic loop.
- Added `nzw investigate <url> [--objective ...]` CLI subcommand in `src/main.rs`.

### Strategic Reorientation & Defect Reconciliation (2026-11-24)
- Added [docs/migration/original-agentic-vision.md](docs/migration/original-agentic-vision.md) recovering `./legacy` product intent and agentic lessons.
- Added [docs/product/vision-and-strategy.md](docs/product/vision-and-strategy.md) and [docs/product/competitive-landscape.md](docs/product/competitive-landscape.md).
- Added [docs/evaluation/defect-register.md](docs/evaluation/defect-register.md) verifying 14 concrete defects/risks against the current Rust codebase.
- Added [ADR 0005](docs/adr/0005-agentic-investigation-architecture.md) (amending ADR 0004) with `rig-core` evaluation and the hierarchical hypothesis-driven investigation architecture.
- Replaced phase-complete roadmap with capability-driven Milestones A–F in [docs/roadmap.md](docs/roadmap.md).

### Phase 5: Production Hardening (2026-11-24)
- Added structured `tracing` and `tracing-subscriber` (`RUST_LOG` on `stderr`) across CLI, HTTP collection, and bounded adapters.
- Added chaos and cancellation integration tests (`tests/chaos_and_cancellation.rs`) covering stalled servers, mid-stream drops, and future cancellation.
- Added `cargo-audit` CI job (`.github/workflows/ci.yml`), `task audit` (`Taskfile.yml`), `[profile.release]` (`lto = "thin"`, `strip = "symbols"`), and tag-triggered release packaging (`.github/workflows/release.yml`).

### Phase 4: Optional Intelligence (`KommandantZwerg`) (2026-11-24)
- Added ADR 0004 (`docs/adr/0004-optional-intelligence-kommandant.md`) for provider-independent optional AI synthesis.
- Added `src/intelligence/mod.rs` (`LlmProvider`, `OpenAiCompatibleProvider`, `LlmBudget`, `build_sanitised_prompt`, `synthesise`) with prompt-injection delimiters and `FindingKind::AiInterpretation` tagging.
- Added opt-in `--ai` flag to `nzw check` and marked `DwarfId::Kommandant` as `ImplementationStatus::Implemented`.

### Phase 2: Level 2 Analysers & Subprocess Adapters (2026-11-24)
- Added ADR 0003 (`docs/adr/0003-browser-and-external-tool-adapters.md`) for bounded subprocess adapters and opt-in Level 2 collection.
- Added `EvidenceSnapshot` Level 2 fields (`browser`, `lighthouse`, `axe`) with `#[serde(default)]` backward compatibility.
- Added bounded Lighthouse, headless Chromium CDP, and `axe-core` subprocess adapters (`src/adapters/`) with opt-in `nzw check --lighthouse`, `--browser`, and `--axe` CLI flags.
- Implemented `BrowserZwerg` (`analysis::browser`) and `GestaltungsZwerg` (`analysis::visual`), plus Level 2 Core Web Vitals in `LeistungsZwerg` and `axe-core` evaluation in `ZugänglichkeitsZwerg`.

### Phase 3: Persistence & Regression Analysis (2026-11-24)
- Added TOML configuration (`AppConfig`, `BudgetConfig`, `PolicyConfig`) and `evaluate_policy` quality gates (`src/config.rs`, `--config`, `--fail-on`).
- Added bounded concurrent batch auditing (`collection::collect_batch` with Tokio `Semaphore` + `nzw batch <targets_file>`).
- Added deterministic `FindingFingerprint` (`domain.rs`) populated automatically for every emitted finding in `analysis::run_all`.
- Added JSONL audit history persistence and `diff_reports` regression classification (`src/persistence.rs`).
- Added `--history <path>` to `nzw check` and `nzw diff <baseline> <current>` CLI subcommand.

### Phase 1: Zwergenbrigade, Shared Document Model & Core Hardening (2026-11-24)
- Added TLS peer certificate extraction (`reqwest::tls::TlsInfo` + `x509-parser`) and `sec.tls.certificate_expiry` check in `SicherheitsZwerg`.
- Added `InhaltsZwerg` (`analysis::content`) consuming shared `DocumentObservations` visible text statistics.
- Added `schemars` `JsonSchema` derives and `tests/schema_contract.rs` integration contract test.
- Added ADR 0002 (`docs/adr/0002-zwergenbrigade-domains-shared-document-and-evidence-levels.md`), `docs/architecture/zwergenbrigade.md`, and `docs/architecture/document-analysis.md`.
- Added central `ZWERGENBRIGADE` registry (`src/brigade.rs`) separating German dwarf identities from `en-GB` ASCII technical modules.
- Hardened `AuditTarget` deserialisation, `MeasurementUnit` enum, `EvidenceLevel` (`Source`/`Rendered`/`Behavioural`), `EvidenceSource`, `.no_proxy()` DNS-pinning protection, end-to-end `audit_timeout`, truncated-body skip guardrails, semantic security-header validation, and CLI exit codes (`0`/`1`/`2`).
- Added single-parse `DocumentObservations` (`analysis::document`).
- Implemented `NetzZwerg`, `SicherheitsZwerg`, `LeistungsZwerg` (HTTP), `StrukturZwerg`, `ZugänglichkeitsZwerg` (Source), `SuchZwerg`, and `DokumentationsZwerg` CLI presentation.

### Phase 0: Architectural Reorientation & Rust Project Initialisation (2026-11-24)
- Created `rewrite/rust` branch preserving the Python prototype on `main` and in `legacy/`.
- Added ADR 0001, capability inventory, rewrite strategy, target architecture specs, roadmap, `LICENSE` (MIT), `AGENTS.md`, `docs/conventions.md`, `Taskfile.yml`, and CI quality gates.

## [0.1.0-python] - `main`

- Experimental Python prototype implementing seven Zwerg analysers, Typer/Rich CLI, OpenAI/CrewAI integration, and PDF/JSON reporting. Preserved on `main` as historical reference.
