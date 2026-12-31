# NetzZwergenWacht

**Kleine Zwerge. Große Sorgfalt.**

**Documentation:** [https://guttenbergovitz.github.io/netzzwergenwacht/](https://guttenbergovitz.github.io/netzzwergenwacht/) · [Quick start](https://guttenbergovitz.github.io/netzzwergenwacht/getting-started/quick-start/) · [Remediation workflow](https://guttenbergovitz.github.io/netzzwergenwacht/user-guide/remediation-workflow/) · [Rules (326)](https://guttenbergovitz.github.io/netzzwergenwacht/reference/rules/) · [Benchmarks](https://guttenbergovitz.github.io/netzzwergenwacht/developer-guide/benchmarks-and-evaluation/)

NetzZwergenWacht is an evidence-driven external web quality and reliability auditing engine with
optional AI-assisted analysis. It collects typed observations about a web application, evaluates
them with deterministic analysers, and lets an operator — or, optionally, a language model
coordinator — investigate the results without ever inventing a measurement.

The brigade consists of eleven dwarfs (`Die Zwergenbrigade`). Each one owns one competency, and
every finding they publish points back to the evidence it was derived from.

**Status: `0.5.0-alpha.2` (pre-release)** (see `Cargo.toml` for the exact version). The command line, the MCP server and the terminal
workbench (Zwergenleitstand) are the established interfaces. The desktop Workbench is an alpha and a
demonstration: it starts audits and investigations (`Investigate` tab with session-only masked API
key entry), browses the audited sites, their runs, findings and evidence, compares runs, exports
them and summarises them, and the MCP server gives the same to AI agents. It is not production
acceptance. See [Known limitations](#known-limitations). An initial anonymised four-site real-world
pilot is recorded in [`docs/evaluation/real-world-corpus.md`](docs/evaluation/real-world-corpus.md);
human-labelled ground-truth precision/recall scoring remains open.

## What is NetzZwergenWacht?

NetzZwergenWacht answers one question honestly: *what can we actually observe about this web
application from the outside, and what does that observation justify us saying?*

The deterministic core runs with no API key and no network dependency beyond the target itself.
It collects:

- HTTP response metadata, headers, redirect chains and bounded body text.
- TLS certificate metadata, including DNS CAA records when a resolver is explicitly configured.
- Headless Chromium observations: rendered DOM segmentation, resource timings, browser timeline,
  console errors, accessibility tree, geometry, cookies, storage, security posture, performance
  entries, structured data, responsive comparison, service workers and visual artefacts.
- Optional `axe-core` and Lighthouse results when those instruments are installed.

The default verdict is conservative on purpose. When a collector is skipped, failed or could not
observe a field, the report says so. A missing measurement is never rendered as `0`, `false` or an
empty list.

## What can it investigate?

| Area | Deterministic | Requires a browser | Requires a language model |
| --- | --- | --- | --- |
| HTTP status, headers, redirects, body text | Yes | No | No |
| TLS certificate metadata | Yes | No | No |
| DNS CAA (opt-in resolver) | Yes | No | No |
| Rendered DOM content and text fingerprints | No | Yes | No |
| Request timeline, chains and failed dependencies | No | Yes | No |
| Interactive element inventory and application state | No | Yes | No |
| Accessibility tree and geometry | No | Yes | No |
| Cookies, storage, third-party origins, security posture | No | Yes | No |
| Core Web Vitals observations (LCP, CLS, long tasks) | No | Yes | No |
| Structured data, indexability signals, link graph | No | Yes | No |
| Responsive comparison across viewports | No | Yes | No |
| `axe-core` accessibility rule results | No | No (`axe` binary) | No |
| Lighthouse Web Vitals report | No | No (`lighthouse` binary) | No |
| Hypothesis-driven investigation and specialist consultation | No | No | Yes |
| Autonomous patrol with written executive summary | No | Optional | Optional |

Measured zero, measured `false` and genuinely unobservable evidence are different states, and the
reports, queries and the workbench keep them different.

## Quick start

### Option 1: Zero-setup full audit (Docker `full`)

Bundles `nzw`, headless Chromium, Node.js 22, `@axe-core/cli`, Lighthouse, `vnu` and `testssl.sh`:

```bash
docker run --rm --shm-size=1gb guttenbergovitz/netzzwergenwacht:main check --auto-instruments https://example.org
```

### Option 2: Local source build

```bash
git clone https://github.com/guttenbergovitz/netzzwergenwacht.git
cd netzzwergenwacht
task setup      # fetch dependencies, build the crate (checks live in `task doctor`)
task doctor     # report which instruments and configuration are available
task tui        # launch the Zwergenleitstand workbench
task desktop    # open the desktop Workbench (early alpha)
```

The same flow without Task:

```bash
git clone https://github.com/guttenbergovitz/netzzwergenwacht.git
cd netzzwergenwacht
cargo build --locked
cargo run --locked -- doctor
cargo run --locked -- tui
```

A deterministic audit needs nothing else:

```bash
cargo run --locked -- check https://example.org
```

## Installation

`cargo install --path . --locked` installs the `nzw` binary into `~/.cargo/bin`
(`task install` runs exactly that). `task uninstall` removes it again.

Requirements:

- Rust 1.100 or newer (the crate uses edition 2024).
- Node.js 22 or newer **only** for browser-backed collectors. Node 22 provides the built-in
  `WebSocket` and `fetch` used by the Chrome DevTools Protocol harness, so no npm packages are
  required.
- Chromium, Google Chrome or a compatible binary for browser-backed collectors. Set
  `NZW_CHROMIUM_BIN` if it is not discoverable on `PATH`.
- Optional: `axe` for `axe-core` checks, `lighthouse` for Lighthouse metrics, `vnu` for HTML conformance and `testssl.sh` for TLS enumeration (`NZW_VNU_BIN`, `NZW_TESTSSL_BIN`).
- The desktop Workbench only: the platform webview (WKWebView on macOS, WebView2 on Windows,
  WebKitGTK on Linux). It is built and checked on macOS. Linux and Windows are not yet verified.
  `rust-toolchain.toml` also installs the `wasm32-unknown-unknown` target, which the browser-facing
  crates are checked against.

`nzw doctor` reports each of these as `ready`, `optional`, `missing` or `unsupported`, with a hint
for anything that blocks the modes you intend to use. The desktop Workbench shows the same list on its Tools screen and does not bundle the instruments.

### Docker and Docker Compose

The repository provides a multi-target `Dockerfile` and a profile-driven `docker-compose.yml`:

- **full (`guttenbergovitz/netzzwergenwacht:main`)**: bundles `nzw` together with
  headless Chromium, Node.js 22, `@axe-core/cli`, Lighthouse, the Nu HTML Checker (`vnu`) and
  `testssl.sh` so all Level 1, Level 2 and Level 3 instruments report `ready` out of the box.
- **slim (`guttenbergovitz/netzzwergenwacht:main-slim`)**: minimal `debian:bookworm-slim` image
  containing only the `nzw` binary, root certificates and `tini` for fast deterministic Level 1
  audits, diffing, verification and MCP serving.

```bash
# Run a full audit with all instruments enabled
docker run --rm --shm-size=1gb guttenbergovitz/netzzwergenwacht:main check --auto-instruments https://example.org

# Bake a default target URL and private-network policy at build time
docker build --target full \
  --build-arg NZW_DEFAULT_URL=http://pruefstand:8080/healthy.html \
  --build-arg NZW_ALLOW_PRIVATE=true \
  -t netzzwergenwacht:custom .

# Override the target URL at runtime via NZW_TARGET_URL or URL
URL=https://example.org docker compose run --rm nzw check --auto-instruments

# Run the full Level 2/3 suite against the containerised Zwergenprüfstand fixture server
task docker:test

# Launch the interactive Zwergenleitstand TUI or local Ollama AI investigation via Compose profiles
task docker:tui URL=https://example.org
task docker:ai MODEL=qwen2.5-coder:7b
```

## Diagnostic instruments

| Instrument | Used by | Availability |
| --- | --- | --- |
| Built-in HTTP/TLS collector | `check`, `diff`, `verify`, `patrol`, `investigate`, `tui` | Always |
| DNS-over-HTTPS CAA lookup | `check`, `tui` (when `[dns]` is configured) | Opt-in |
| Chromium via CDP harness | `--browser` collectors, browser evidence queries | Needs Node 22+ and Chromium |
| `axe-core` | `--axe` | Needs the `axe` binary |
| Lighthouse | `--lighthouse` | Needs the `lighthouse` binary |
| Language model provider | `investigate --ai`, `patrol`, agentic TUI missions | Needs a configured provider |

## Starting Zwergenleitstand

```bash
nzw tui
nzw tui https://example.org --mode investigate --config nzw.toml
nzw tui --report saved-audit.json
```

The launcher (`Mission Control`) collects the target, the run mode, the provider and model, a
session-only credential, the Level 2 instruments, and the target policy. `r` opens the Mission
Review, which shows the resolved routing, budget and configuration source before anything runs.
The `Overview` dashboard presents a measured Domain Scoreboard, Verified Check Pass-Rate,
honest EAA / WCAG 2.1 AA automated signals, and an interactive Executive Domain Brief (`Enter` on
any specialist), while `Findings` and `Evidence` render `cargo`-style source excerpts for observed
defects. Press `e` to export a self-contained HTML report.
See [the terminal workbench guide](docs-site/content/user-guide/terminal-workbench.md) for the full keymap.

## Starting the desktop Workbench

```bash
task desktop                          # reads .nzw/evidence, the store `nzw` writes
task desktop EVIDENCE_DIR=/some/dir   # read another store
```

The Workbench is for product owners and engineers who need a decision rather than a diagnostic
session. It runs the same engine as the command line and the terminal workbench, so the same
evidence and configuration give the same findings and verdicts in every interface. A test that runs
one fixture through the library, the CLI, MCP, Ratatui and the Workbench's service enforces it.

| Screen | What it shows |
| --- | --- |
| Dashboard | Opens first. A written summary of the run (what could not be established first, then what failed, what changed and which theme to start with, each sentence with the fact behind it), a tile per quality domain, findings by severity and theme, and the change over comparable runs. No score |
| Brigade | Die Zwergenbrigade: the motto and the eleven Zwerge with their role, what each answers for and how many findings each raised in the run on screen |
| Overview | The latest recorded run as recorded: application, policy outcome and violations, overall and per-domain verdicts, critical and high findings, page counts and why the crawl ended, known limitations |
| Domains | Every quality domain with its verdict, counts and the engine's reason, and what each verdict means |
| Findings | Every finding of a run, filtered and grouped by theme, with its evidence, waivers, and export to CSV, JSON, an HTML report or Markdown for an AI agent |
| Evidence | The run, its issues, observations with source excerpts, and subresources |
| History | Recorded runs, one opened at a time, a comparison of two, and a choice of the run the other screens show |
| Tools | Which instruments (Chromium, Node.js, axe-core, Lighthouse, vnu, testssl.sh) can be used |
| Audit | Start a scan of an application or a check of one page, follow its progress, cancel it, and see how it ended |

Verdicts are `Passed`, `Failed`, `Insufficient evidence`, `Not evaluated` and `Execution error`, plus
`Not applicable` and `Waived`. A domain whose checks never ran is `Not evaluated`; one whose
evidence could not be collected is `Execution error`. Neither is a pass, and there is no score. A
product that was never audited reads "Not audited" and shows no verdict. A cancelled run records
nothing.

The interface uses Lato, Commit Mono for identifiers, Lucide line icons and the dark or light variant of the
[Guttenbergovitz theme](https://github.com/guttenbergovitz/guttenbergovitz-theme), following the
system preference with a manual switch. The fonts and icons are embedded, so it needs no network.
See [the desktop workbench guide](docs-site/content/user-guide/desktop-workbench.md).

## Using the results from an AI agent (MCP)

`nzw mcp` is an MCP server on standard input and output, for coding agents such as Claude Code,
Cursor and Kiro. Start it with `nzw mcp --evidence-dir .nzw/evidence`, and add `--allow-private`
only to let the agent audit a local development server. Both are fixed when the server starts, and
a tool call cannot change them.

Five tools work through the same service as the desktop Workbench, so an
agent sees the same verdicts, themes and waivers as a person:

| Tool | What it gives |
| --- | --- |
| `nzw_run_context` | A map of a run in Markdown: how to read it, the summary, what could not be established, the quality domains and the problems grouped by rule |
| `nzw_issues` | The problems of a run grouped by rule, worst first, with example pages and the engine's recommendation. Filters as on the Findings screen, and paging by cursor |
| `nzw_finding` | One rule on one page in full: evidence, source excerpt with line and column, and any waiver |
| `nzw_recheck` | Check a fix: audits the named pages and compares them with a baseline run (see below) |
| `nzw_compare` | What changed between two runs of the same site: new, resolved and persistent findings, and the ones the other run could not confirm, which are never counted as resolved or new. Without a baseline it uses the previous comparable run, and runs that cannot be compared are refused with every reason |

`nzw_recheck` is the one that audits: after a change it audits the pages you name (at most 10, on the
application of the baseline run) with the same single-page audit as `nzw check`, records each audit as
a run and says for the problems of the baseline on those pages whether each is `gone`, `still_there`,
`new` or `not_established`. A problem is `gone` only when the audit fully observed the page and had
every check its specialist needs, so a fix the audit cannot confirm is never called fixed. A local
development server needs `nzw mcp --allow-private`.

The server also offers resources, which a client can attach: `nzw://run/{run}/context` (the map of a
run) and `nzw://run/{run}/issue/{rule}` (one problem across its pages), and two prompts,
`explain-run` and `fix-run`, that put the tools in order. The prompts are written by the server and
are not engine output.

Text that comes from the audited application is in an `untrusted` object and is data, not
instructions. That marks the text and does not stop a model from following it. The older tools
(`nzw_audit_url`, `nzw_scan_site`, `nzw_list_runs` and the `nzw_query_*` tools) are unchanged. The
design is in `docs/adr/0050-mcp-agent-interface-over-the-workbench-service.md`.

## Deterministic audits

```bash
nzw check https://example.org --browser --axe --lighthouse
nzw check https://example.org --profile nzw-profile.toml
nzw check https://example.org --format markdown
nzw batch targets.txt --max-concurrency 4 --history audit-history.jsonl
nzw check https://example.org --fail-on high
nzw scan https://example.org --max-pages 50 --browser-sample 3
nzw probe scope.toml   # explicit cross-identity GET checks only (ADR 0051)
```

`nzw probe` is never started by `check`, `scan`, `investigate`, `patrol` or MCP tools. It sends
`GET` requests without following redirects, requires `NZW_PROBE_*` credential environment
variables, keeps plain `http` restricted to loopback/private origins and treats `429`/WAF challenges
as `Inconclusive`. See [access-control probes](docs-site/content/user-guide/access-control-probes.md).

`check` returns a non-zero exit code when the quality gate fails, which makes it usable directly in
CI. An optional `--profile` supplies a versioned `ApplicationQualityProfile` (expected collectors,
performance budgets, and documented rule waivers). `batch` reads one URL per line and ignores `#`
comments.

`scan` is the application-wide counterpart to `check`: it crawls the same-origin surface
concurrently within an explicit page, depth and time bound, acquires each shared subresource once
(attributing shared dependency failures across affected pages), evaluates the origin's `robots.txt`
before requesting anything, optionally samples up to `--browser-sample` pages in headless
Chromium/Chrome, and retains the coverage and resource observations in the local evidence store at
`.nzw/evidence/evidence.db`. Coverage is reported as a partition of the discovered population, so a
bounded scan never presents itself as a complete one.

## CI/CD

`nzw` asks no questions and reports its result in the exit code, so a pipeline step is one command:

```bash
docker run --rm guttenbergovitz/netzzwergenwacht:main-slim check https://staging.example.com --fail-on high
```

| Exit code | Meaning |
| --- | --- |
| `0` | The quality gate passed |
| `1` | The gate failed |
| `2` | Bad input, refused target, failed collection or another execution error |
| `3` | Not enough evidence to pass |

Set `--fail-on`: without a threshold, any finding of severity low or higher fails the build. Examples for GitHub Actions and GitLab CI, report formats and waivers are in [Use it in CI](https://guttenbergovitz.github.io/netzzwergenwacht/user-guide/ci/).

## Agentic investigations

```bash
export NZW_LLM_API_KEY=...        # or OPENAI_API_KEY / ANTHROPIC_API_KEY
nzw investigate https://example.org --objective "Assess release readiness"
nzw investigate https://example.org --format markdown --audience po
```

`KommandantZwerg` proposes hypotheses, calls the offline evidence query tools and can discover and invoke tools from a dynamic 40-tool RAG catalogue via `search_tools`, `describe_tool` and `invoke_tool` (ADR 0060), and must cite the
observation it relied on. A hypothesis that requests evidence without citing any is recorded as
`inconclusive` rather than accepted. If no model is configured for the coordinator, `nzw investigate`
still runs the deterministic baseline first, retains that baseline report, and exits non-zero (`2`)
with an explicit `agentic investigation not completed` message instead of substituting another
provider or fabricating an investigation (ADR 0026). Follow-up acquisition can also
run as typed L0–L3 intents with separate follow-up and deep budgets and code-level loop guards
(ADR 0055, ADR 0056): Level 3 work stays `blocked` with a SHA-256-hashed `ApprovalRequest` until an
attributed `OperatorDecision` for the exact spec is supplied through the scheduler API (the
TUI approval modal in `src/tui/views/approvals.rs` records decisions and steering intent locally;
the live mid-run executor hook is still pending), and `MutatingJourney` specs require their dedicated engine.

## Autonomous patrols

```bash
nzw patrol https://example.org --max-pages 10
nzw patrol --targets applications.toml --browser
```

Patrols keep persistent application memory in `.nzw/memory` (shared with the workbench), so later
runs compare against earlier observations, reuse unchanged pages and report anomalies against
history.

## Provider and model configuration

Configuration is one TOML model shared by the CLI and the workbench:

```toml
[models.default]
provider = "openai"          # openai | anthropic | ollama
model = "your-model-id"
api_key_env = "OPENAI_API_KEY"
```

```toml
[models.kommandant]
provider = "anthropic"
model = "your-coordinator-model-id"

[models.specialist]
provider = "openai"
model = "your-specialist-model-id"

[models.dwarfs.sicherheits]
provider = "openai"
model = "your-security-model-id"
```

Resolution order is per-dwarf table, then role table, then `models.default`. In the workbench,
`Discover models` queries the provider's advertised model list, `Test reachability (free)` checks
endpoint reachability, authentication and model advertisement without billing tokens, and
`Test model invocation (billable tokens!)` sends an explicit minimal completion (max 16 tokens)
before a mission starts; credentials entered there live only in the session store. Inspect the
resolved routing without starting a run:

```bash
nzw config show
nzw config show --config examples/config-hybrid-routing.toml --format json
```

Credentials are never written to disk by NetzZwergenWacht. The workbench holds a entered credential
in a session-scoped store keyed by provider and endpoint, masks it in the interface, excludes it
from reports, events and subprocess environments, and discards it when the session ends. The CLI
reads credentials from the environment variables named in configuration. Full details are in
[the configuration guide](docs-site/content/getting-started/configuration.md).

## Reports and historical comparison

```bash
nzw check https://example.org --format json > audit.json
nzw check https://example.org --format html -o audit-report.html
nzw check https://example.org --format sarif -o audit-report.sarif
nzw scan https://example.org --browser-sample 3 --format html -o scan-report.html
nzw check https://example.org --history audit-history.jsonl
nzw diff audit-baseline.json audit-current.json
nzw verify https://example.org --baseline audit-history.jsonl
nzw report audit.json --format markdown --audience pm
```

Investigation and patrol reports retain the evidence snapshot they were derived from, so the
workbench can re-query the same observations offline (`nzw tui --report investigation.json`) without
contacting the target again. When a report deliberately omits the snapshot, the interface says the
evidence is unavailable instead of showing an empty capture.

## Architecture

```mermaid
flowchart LR
    subgraph Collect["Collection"]
        HTTP["HTTP / TLS collector"]
        BROWSER["Chromium CDP harness"]
        TOOLS["axe-core / Lighthouse"]
    end

    subgraph Evidence["Typed evidence"]
        SNAP["EvidenceSnapshot"]
        QUERY["Offline evidence query engine"]
    end

    subgraph Reason["Reasoning"]
        ANALYSERS["Deterministic analysers (Zwerge)"]
        AGENTS["KommandantZwerg + specialists"]
    end

    subgraph Output["Output"]
        FINDINGS["Findings and checks"]
        REPORT["Audit / Investigation / Patrol report"]
        MEMORY["Patrol memory and history"]
    end

    subgraph Present["Presentation"]
        TUI["Zwergenleitstand (Ratatui)"]
        CLI["nzw CLI and stored reports"]
        WB["Workbench (Dioxus desktop)"]
    end

    STORE["Evidence store"]

    HTTP --> SNAP
    BROWSER --> SNAP
    TOOLS --> SNAP
    SNAP --> QUERY
    SNAP --> ANALYSERS
    SNAP --> AGENTS
    QUERY --> AGENTS
    ANALYSERS --> FINDINGS
    AGENTS --> FINDINGS
    FINDINGS --> REPORT
    REPORT --> MEMORY
    REPORT --> TUI
    REPORT --> CLI
    REPORT --> STORE
    STORE -- "application service" --> WB
    SNAP --> TUI
```

The evidence snapshot is authoritative. Analysis, investigation, offline exploration and the
workbench all read from it; nothing re-derives a measurement from a different source.

The repository is a Cargo workspace. The engine crate `netzzwergenwacht` stays at the root, with the
`nzw` binary and its tests. The crates under `crates/` hold what an interface needs without the
engine:

| Crate | Purpose |
| --- | --- |
| `nzw-contracts` | Serialisable types shared by every interface: run lifecycle, verdict and finding vocabulary, and the Workbench service's requests, views and events. Compiles for `wasm32`. |
| `nzw-ui` | Shared Dioxus components, the design system and the screens. Links no engine, network or terminal code, and compiles for `wasm32`. |
| `nzw-desktop` | The native host: the window and the local application service. |

The engine's `application::LocalWorkbench` is the one service an interface goes through to start a
run, follow it, cancel it and read back what was recorded. Every interface that runs a check,
investigation, patrol or scan records it in the evidence store with the verdicts it was given, and
the stored verdicts are read back, never recomputed. The decisions are in ADR 0041 to 0048.

## Security and privacy

- Target validation runs before any request, and HTTP clients pin connections to the resolved,
  validated addresses at dial time. Private and loopback targets are rejected unless
  `--allow-private` (or `[policy] allow_private = true`) is set deliberately.
- `Set-Cookie` header values are redacted to `name=<redacted>` on collection and in JSON output;
  raw `http.body_text` is dropped from serialised `AuditReport` and `EvidenceSnapshot` JSON by
  default.
- Active cross-identity access-control probes run only via `nzw probe <file>` (ADR 0051), never
  through `check`, `scan`, `investigate`, `patrol` or MCP tools.
- A configured language model provider receives diagnostic content: page text excerpts, findings,
  headers, URLs and citations that the coordinator is asked to reason about. Do not configure an
  external provider for targets whose content may not leave your network.
- Credentials are session-scoped in the workbench, read from the environment in the CLI, masked in
  the interface, and never serialised into reports, history, memory or events.
- Browser, Lighthouse and `axe` subprocesses run with a restricted environment allow-list, so a
  credential present in the parent shell is not inherited by a child process.
- HTML, page text, selector names and URLs are treated as untrusted input: control characters and
  terminal escape sequences are stripped before anything reaches the terminal.
- The browser sandbox is enabled by default. `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX` exists for
  containerised CI only and must not be set in normal operation.

## Known limitations

- Automated accessibility checks are not proof of WCAG or European Accessibility Act compliance.
  They detect a bounded set of machine-detectable conditions.
- Core Web Vitals observations are laboratory observations from a single instrumented page load, not
  field data. There is no CrUX or RUM integration.
- Behavioural interaction probes are restricted to passive or narrowly scoped disclosure controls
  and are not full user-journey simulations; requests observed during a probe window are
  associations, not proof of causation.
- The DNS CAA lookup requires an explicitly configured DoH endpoint, reports direct records for the
  queried hostname only, and does not model full CAA inheritance.
- No empirical validation of detection quality has been published. The reports describe what was
  observed; they do not claim measured accuracy against a real-world corpus.
- The desktop Workbench is an early alpha and a demonstration, not production acceptance
  (`docs/product/workbench-m1-acceptance.md`). Its summary text is English only and has not been
  tested with business readers. It cannot start an investigation or a patrol.
  It cannot yet configure a crawl strategy, instruments or budgets beyond pages and depth. Its
  look in a live window, keyboard handling there, and its behaviour on Linux and Windows are
  unverified.
- A cancelled run records nothing for `check`/`scan`, cancels pending Level 3 approvals for
  `investigate` and skips overwriting retained memory for `patrol`.
- Not yet implemented: initiator stack frames, INP and full Event Timing, long animation frames,
  main-thread breakdowns, media binary inspection, PDF reports, multi-engine browser coverage and
  historical query surfaces beyond the patrol catalogue.
- External Level 2 instrument subprocesses (`axe`, `lighthouse`) validate the initial target host
  and address before spawning, and Lighthouse blocks selected internal hostnames (`localhost`,
  `*.local`, `*.internal`, `*.home.arpa`, `*.corp`) plus non-proxied WebRTC UDP, **but their
  internal browsers are not routed through a DNS-pinning egress proxy**. Under
  `TargetPolicy::PublicOnly`, a malicious or misconfigured audited page may still instruct `axe`
  or `lighthouse` to fetch a literal private IP address or a hostname resolving to one unless
  isolated by an OS or container egress firewall. `testssl.sh` pins its connection to the validated
  IP address via `--ip`.

## Direction and roadmap

NetzZwergenWacht stays a **standalone-first**, evidence-driven tool that external orchestrators
(such as Ravner) may invoke one way for deep, episodic audits ([ADR 0061](docs/adr/0061-standalone-tool-with-external-orchestrator-support.md)).
All agentic trust, verification and lineage core ADRs (`0052`–`0057`, `0059`–`0060`, `0062`–`0063`) are
`Accepted` with core implementations on `develop`, alongside `EvidenceStore` `SCHEMA_VERSION = 17`,
`--format handoff` (`check`/`report` JSON envelopes, `scan` grouped Markdown batches), `Unique issues`
clustered scan summaries and the read-only MCP tool `nzw_list_lifecycles`.

The next architectural tier under epic `netzzwergenwacht-cmm` remains **`Proposed`** (with first vertical slices landed):
- **Evidence-linked screenshot persistence (`netzzwergenwacht-p31`):** `MIGRATION_V17` (`screenshot_blobs`, `run_screenshots`) stores validated PNG viewport/full-page captures with SHA-256 deduplication, URL secret redaction, CLI `nzw evidence screenshots capture|list|diff` and confined read-only MCP tools `nzw_list_screenshots` / `nzw_diff_screenshots` (metadata and `byte_delta` only, never raw PNG bytes).
- **Dual-graph asset & exploration architecture ([ADR 0065](docs/adr/0065-dual-graph-asset-and-exploration-architecture.md), `Proposed`):** persistent cross-run `AssetGraph` (`MIGRATION_V16`, live write-through on `nzw scan`), `LineageGraph` persistence and live `nzw investigate` write-through (`MIGRATION_V12`), bounded concurrent `PlannerWorkerCoordinator` (`AcquisitionScheduler::run_authorised_batch` with wake-fingerprint deduplication) and nonce-framed `asset_overview`/`coverage_gaps` projections.
- **Deterministic remediation handoff & finding lifecycle ([ADR 0066](docs/adr/0066-deterministic-remediation-handoff-and-finding-lifecycle.md), `Proposed`):** `src/remediation.rs`, `MIGRATION_V15` (`finding_lifecycle`), `--format handoff`, `nzw_list_lifecycles` and `nzw_claim_finding` (strict claim transitions refusing direct `verified`/`regressed` closures).
- **Optional source-repository correlation ([ADR 0067](docs/adr/0067-optional-source-repository-correlation-adapter.md), `Proposed`):** opt-in, read-only, bounded adapter (`src/source_correlation.rs`) wired via `--source-repo <PATH>` on `nzw check|report --format handoff`, keeping the core engine strictly black-box and runtime observations authoritative (`unverified_by_runtime: true`).
- **Empirical validation & three-way benchmarks:** 15-scenario fixture benchmark refreshed against `SquirrelScan 0.0.199` and `SiteOne Crawler 2.5.1` (`docs/evaluation/fixture-benchmark.md`), 100/1,000-page crawl scale comparison (`docs/evaluation/crawl-scale.md`) and initial anonymised four-site real-world corpus evaluation (`docs/evaluation/real-world-corpus.md`); formal human-labelled ground-truth scoring across `5–10` sites and 10,000-page competitor runs remain open.
- **Still pending from earlier ADRs:** live mid-run L3 steering hook (`ADR 0056`), OS keyring backend for `nzw auth` (`ADR 0064`), and DNS-pinning egress proxy for `axe-core`/`lighthouse` subresources.

See the handbook's [status and roadmap](docs-site/content/developer-guide/status-and-roadmap.md) and
[`docs/roadmap.md`](docs/roadmap.md) for the full breakdown.

## Development

```bash
task setup        # fetch and build
task check        # fmt:check, clippy -D warnings, rustdoc -D warnings, tests, wasm32 check
task check:all    # the above plus a release build
task nextest      # the test suite with cargo-nextest
task deny         # advisories, licences, bans and sources; required when Cargo.* changes
task machete      # unused dependencies; required when Cargo.* changes
task wasm         # nzw-contracts and nzw-ui compile for wasm32
task desktop:check # lint the desktop host (needs the platform webview)
task test:browser # ignored live Chromium suites (needs Chromium and Node 22+)
task audit        # cargo audit
```

Reconnaissance work has its own entrypoints, because a capability that can only be exercised by
remembering Cargo incantations is not delivered:

```bash
task scan URL=https://example.org          # crawl, analyse and retain evidence
task scan:private URL=http://127.0.0.1:8080 # the same for a loopback or private target
task test:crawler                          # frontier, robots, concurrency and subresources
task test:store                            # evidence store, schema and migrations
task test:recon                            # crawl → analyse → persist → query, end to end
task bench:store                           # Turso against batched SQLite, identical populations
task bench:crawler                         # crawl wall clock at concurrency 1 and 4
```

`task check` is an engineering gate; `nzw check <url>` is a diagnostic audit. The required gates are:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
cargo test --all-targets --locked
cargo build --release --locked
cargo check -p nzw-contracts -p nzw-ui --target wasm32-unknown-unknown --locked
```

The gates cover the engine, `nzw-contracts` and `nzw-ui`. `nzw-desktop` is not a default workspace
member because it needs a platform webview; lint it with `task desktop:check`.

Work follows Git Flow with Conventional Commits, and tasks are tracked with Beads (`bd ready`). See
`docs/conventions.md` for branching, releases and the workspace rules, and `AGENTS.md` for the
engineering standards.

Architectural decisions live in `docs/adr/`. Temporary design notes belong in `.specs/`, which is
not committed.

## Documentation

| Document | Purpose |
| --- | --- |
| [Handbook](https://guttenbergovitz.github.io/netzzwergenwacht/) | Installation, user guide, command and rule reference |
| [Configuration](docs-site/content/getting-started/configuration.md) | Configuration discovery, schema, routing, credentials and troubleshooting |
| `docs-site/content/user-guide/terminal-workbench.md` | Terminal workbench views, launcher and keymap |
| `docs-site/content/user-guide/desktop-workbench.md` | Desktop Workbench screens, verdicts and limits |
| `docs/product/workbench-m1-acceptance.md` | Milestone 1 demonstration script, acceptance record and known limitations |
| `docs/conventions.md` | Branching, releases, commits and the workspace layout |
| `docs/architecture/workbench-presentation-contracts.md` | How the Workbench's views map to the engine's types, and the verdict vocabularies |
| `docs/architecture/collection-engine.md` | Collector design, bounds and evidence semantics |
| `docs/architecture/agentic-loop-and-trust-boundaries.md` | Implemented agentic loop (`ADRs 0055, 0056, 0060`) vs active gaps and `Proposed` trust ADRs |
| `docs-site/content/developer-guide/status-and-roadmap.md` | Handbook overview of project maturity, limits and phased direction |
| `docs-site/content/developer-guide/agentic-architecture.md` | Handbook guide to `KommandantZwerg`, Rig tool RAG, dual budgets and approvals |
| `docs-site/content/developer-guide/adrs.md` | Handbook index of ADRs `0001`–`0063` with current statuses |
| `docs/research/collector-capability-matrix.md` | What each collector observes and with what limits |
| `docs/roadmap.md` | Honest status per observation family |
| `docs/adr/` | Architecture decision records, including the Workbench (0041 to 0048) |
| `CHANGELOG.md` | What changed in each release |

## Licence

See `LICENSE` in the repository root.
