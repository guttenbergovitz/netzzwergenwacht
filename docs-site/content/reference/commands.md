+++
title = "Commands"
description = "The help text of every nzw command."
weight = 1
+++

## nzw auth

```text
Manage non-secret LLM provider account profiles (ADR 0064)

Usage: nzw auth [OPTIONS] <COMMAND>

Commands:
  login   Save a non-secret provider account profile (never stores plaintext secrets on disk)
  list    List configured provider account profiles (never prints secrets)
  switch  Switch the active account for a provider
  logout  Remove a saved provider account profile
  help    Print this message or the help of the given subcommand(s)

Options:
      --profiles-file <PROFILES_FILE>  Override the path to `auth-profiles.toml`
  -h, --help                           Print help
```

## nzw check

```text
Run a bounded deterministic audit against a target URL

Usage: nzw check [OPTIONS] <URL>

Arguments:
  <URL>
          Target HTTP or HTTPS URL to audit

Options:
      --config <CONFIG>
          Optional path to a TOML configuration file (`nzw.toml`)

      --profile <PROFILE>
          Optional path to a versioned Application Quality Profile (`nzw-profile.toml`)

  -f, --format <FORMAT>
          Output format

          Possible values:
          - text
          - json
          - markdown
          - html
          - sarif
          - llm
          - junit
          - github
          - sitemap
          - llms
          - handoff:  Deterministic remediation handoff envelopes / grouped fix batches (ADR 0066)

          [default: text]

  -o, --output <OUTPUT>
          Optional file path to write the rendered output (`json`, `html`, `markdown`, `text`)

      --allow-private
          Allow loopback and private network targets (for local testing only)

      --timeout-secs <TIMEOUT_SECS>
          Per-request HTTP timeout in seconds

      --audit-timeout-secs <AUDIT_TIMEOUT_SECS>
          End-to-end collection deadline in seconds (including DNS and redirects)

      --max-redirects <MAX_REDIRECTS>
          Maximum number of HTTP redirects to follow

      --fail-on <FAIL_ON>
          Fail quality gate if any finding has severity >= this threshold

          [possible values: critical, high, medium, low, info]

      --history <HISTORY>
          Optional JSONL file path to append this audit report for history/regression tracking

      --evidence-dir <EVIDENCE_DIR>
          Directory for the evidence store (defaults to `.nzw/evidence`)

      --no-store
          Skip recording the run in the evidence store (leaves no `.nzw/` directory behind)

      --source-repo <SOURCE_REPO>
          Optional local source repository root for read-only, bounded correlation on `--format handoff` (ADR 0067)

      --lighthouse
          Run optional Level 2 Lighthouse subprocess adapter for Core Web Vitals

      --browser
          Run optional Level 2 headless Chromium subprocess adapter (`BrowserZwerg` & `GestaltungsZwerg`)

      --axe
          Run optional Level 2 `axe-core` subprocess adapter (`ZugänglichkeitsZwerg`)

      --auto-instruments
          Automatically select and run available diagnostic adapters (`browser`, `lighthouse`, `axe`, `vnu`, `testssl.sh`) based on target and budget

      --user-agent-comparison
          Opt in to bounded same-origin user-agent comparison re-fetches under the shared audit deadline (ADR 0035)

      --ai
          Run optional `KommandantZwerg` AI synthesis (requires `NZW_LLM_API_KEY`)

      --tui
          Launch the interactive Zwergenleitstand TUI workbench for this check

  -h, --help
          Print help (see a summary with '-h')
```

## nzw batch

```text
Run a bounded deterministic audit over a list of URLs (one per line, `#` comments allowed)

Usage: nzw batch [OPTIONS] <TARGETS_FILE>

Arguments:
  <TARGETS_FILE>
          Path to a file containing target URLs

Options:
      --config <CONFIG>
          Optional path to a TOML configuration file (`nzw.toml`)

  -f, --format <FORMAT>
          Output format

          Possible values:
          - text
          - json
          - markdown
          - html
          - sarif
          - llm
          - junit
          - github
          - sitemap
          - llms
          - handoff:  Deterministic remediation handoff envelopes / grouped fix batches (ADR 0066)

          [default: text]

  -o, --output <OUTPUT>
          Optional file path to write the rendered batch report (`json`, `html`, `sarif`, `markdown`, `text`)

      --allow-private
          Allow loopback and private network targets (for local testing only)

      --max-concurrency <MAX_CONCURRENCY>
          Maximum concurrent targets

      --fail-on <FAIL_ON>
          Fail quality gate if any target has a finding with severity >= this threshold

          [possible values: critical, high, medium, low, info]

      --history <HISTORY>
          Optional JSONL file path to append all generated audit reports

  -h, --help
          Print help (see a summary with '-h')
```

## nzw config

```text
Inspect the resolved configuration without starting a run

Usage: nzw config <COMMAND>

Commands:
  show  Print the effective configuration with credentials redacted
  help  Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## nzw validate

```text
Validate a target URL against target and SSRF policies without fetching

Usage: nzw validate [OPTIONS] <URL>

Arguments:
  <URL>  Target URL to validate

Options:
      --allow-private  Allow loopback and private network targets
  -h, --help           Print help
```

## nzw doctor

```text
Report which local instruments and configuration are available

Usage: nzw doctor [OPTIONS]

Options:
      --config <CONFIG>
          Optional path to a TOML configuration file (`nzw.toml`)

  -f, --format <FORMAT>
          Output format

          Possible values:
          - text
          - json
          - markdown
          - html
          - sarif
          - llm
          - junit
          - github
          - sitemap
          - llms
          - handoff:  Deterministic remediation handoff envelopes / grouped fix batches (ADR 0066)

          [default: text]

  -h, --help
          Print help (see a summary with '-h')
```

## nzw scan

```text
Run deterministic application-wide reconnaissance and retain the evidence.

Unlike `check`, which inspects a single page, `scan` crawls the same-origin application surface concurrently, acquires shared subresources once, records explicit coverage and stores the observations in the local evidence store.

Usage: nzw scan [OPTIONS] <URL>

Arguments:
  <URL>
          Target HTTP or HTTPS URL to reconnaissance

Options:
      --config <CONFIG>
          Optional path to a TOML configuration file (`nzw.toml`)

  -f, --format <FORMAT>
          Output format

          Possible values:
          - text
          - json
          - markdown
          - html
          - sarif
          - llm
          - junit
          - github
          - sitemap
          - llms
          - handoff:  Deterministic remediation handoff envelopes / grouped fix batches (ADR 0066)

          [default: text]

      --allow-private
          Allow loopback and private network targets (for local testing only)

      --fail-on <FAIL_ON>
          Fail release gate if any finding has severity >= this threshold

          [possible values: critical, high, medium, low, info]

      --max-pages <MAX_PAGES>
          Maximum number of pages to acquire (overrides `--level` default)

      --max-depth <MAX_DEPTH>
          Maximum link-following depth from the seed URL (overrides `--level` default)

      --level <LEVEL>
          Depth preset (`quick`, `surface`, or `full`)

          [default: surface]
          [possible values: quick, surface, full]

      --rule-include <RULE_INCLUDE>
          Include only rules matching these IDs or trailing `*` prefix globs

      --rule-exclude <RULE_EXCLUDE>
          Exclude rules matching these IDs or trailing `*` prefix globs

      --ignore-file <IGNORE_FILE>
          Optional ignore file path (defaults to `.nzwignore` when present)

      --check-external
          Opt-in check of external links discovered during the scan (up to 25 unique URLs)

      --audit-timeout-secs <AUDIT_TIMEOUT_SECS>
          End-to-end crawl deadline in seconds

      --browser-sample <BROWSER_SAMPLE>
          Run headless browser checks on up to N sampled pages from the crawl

          [default: 0]

  -o, --output <OUTPUT>
          Optional file path to write the rendered scan report (`json`, `html`, `markdown`, `text`)

      --evidence-dir <EVIDENCE_DIR>
          Directory for retained evidence (defaults to `.nzw/evidence`)

      --reuse-cache
          Reuse persisted `ETag`/`Last-Modified` validators for conditional re-crawls (enabled by default; retained for compatibility)

      --no-cache
          Disable persisted conditional re-crawl cache for a cold scan

      --auto-instruments
          Automatically select and run available diagnostic instruments (enabled by default; retained for compatibility)

      --no-auto-instruments
          Disable automatic diagnostic instrument selection (`browser` sampling, `testssl.sh`)

      --strategy <STRATEGY>
          Crawling strategy for page discovery (`http`, `adaptive`, or `rendered`). Defaults to `adaptive`, or to `http` with `--no-auto-instruments`; an explicit value always applies

          [possible values: http, adaptive, rendered]

  -h, --help
          Print help (see a summary with '-h')
```

## nzw diff

```text
Compare a baseline and current audit report (JSON or JSONL) for regressions

Usage: nzw diff [OPTIONS] <BASELINE> <CURRENT>

Arguments:
  <BASELINE>
          Path to baseline JSON or JSONL report file

  <CURRENT>
          Path to current JSON or JSONL report file

Options:
  -f, --format <FORMAT>
          Output format

          Possible values:
          - text
          - json
          - markdown
          - html
          - sarif
          - llm
          - junit
          - github
          - sitemap
          - llms
          - handoff:  Deterministic remediation handoff envelopes / grouped fix batches (ADR 0066)

          [default: text]

  -o, --output <OUTPUT>
          Optional file path to write the rendered diff (`json`, `html`, `sarif`, `markdown`, `text`)

  -h, --help
          Print help (see a summary with '-h')
```

## nzw investigate

```text
Run a hypothesis-driven `KommandantZwerg` investigation (requires `NZW_LLM_API_KEY`)

Usage: nzw investigate [OPTIONS] <URL>

Arguments:
  <URL>
          Target HTTP or HTTPS URL to investigate

Options:
      --objective <OBJECTIVE>
          Stakeholder objective guiding the investigation

          [default: "Assess overall web quality and release readiness"]

      --allow-private
          Allow loopback and private network targets (for local testing only)

  -f, --format <FORMAT>
          Output format

          Possible values:
          - text
          - json
          - markdown
          - html
          - sarif
          - llm
          - junit
          - github
          - sitemap
          - llms
          - handoff:  Deterministic remediation handoff envelopes / grouped fix batches (ADR 0066)

          [default: text]

      --audience <AUDIENCE>
          Target stakeholder perspective for Markdown output

          [default: technical]
          [possible values: pm, po, cto, technical]

      --events
          Include chronological `InvestigationEvent` trace in text output

      --tui
          Launch the interactive Zwergenleitstand TUI workbench for this investigation

      --config <CONFIG>
          Path to a TOML configuration file (optional in CLI and TUI modes)

      --embedder-url <EMBEDDER_URL>
          Optional loopback-only HTTP embedder base URL for the tool catalogue (ADR 0060)

      --embedder-model <EMBEDDER_MODEL>
          Model identifier for `--embedder-url`

      --embedder-api <EMBEDDER_API>
          Wire API for `--embedder-url` (`ollama` or `openai-compatible`)

          [possible values: ollama, open-ai-compatible]

  -h, --help
          Print help (see a summary with '-h')
```

## nzw verify

```text
Re-audit a target and verify whether baseline findings are resolved or unverified

Usage: nzw verify [OPTIONS] <URL>

Arguments:
  <URL>
          Target HTTP or HTTPS URL to re-investigate

Options:
      --baseline <BASELINE>
          Path to baseline JSONL/JSON report file

      --latest
          Compare against the newest stored run for this URL that persisted its `evaluated_rules`

      --allow-private
          Allow loopback and private network targets (for local testing only)

  -f, --format <FORMAT>
          Output format

          Possible values:
          - text
          - json
          - markdown
          - html
          - sarif
          - llm
          - junit
          - github
          - sitemap
          - llms
          - handoff:  Deterministic remediation handoff envelopes / grouped fix batches (ADR 0066)

          [default: text]

  -o, --output <OUTPUT>
          Optional file path to write the rendered verification report

      --rule <RULE>
          Optional rule identifier filter to scope verification to a single rule

      --baseline-run-id <BASELINE_RUN_ID>
          Optional baseline run ID for attaching visual screenshot pixel diffs from the evidence store

      --current-run-id <CURRENT_RUN_ID>
          Optional current run ID for attaching visual screenshot pixel diffs from the evidence store

      --browser
          Enable headless Chromium collection during verification (auto-enabled when baseline used it)

      --axe
          Enable `axe-core` rendered accessibility collection during verification

      --lighthouse
          Enable Lighthouse performance collection during verification

  -h, --help
          Print help (see a summary with '-h')
```

## nzw evidence

```text
Inspect and verify exported evidence bundles offline

Usage: nzw evidence <COMMAND>

Commands:
  verify       Verify an exported evidence bundle offline without extracting it
  screenshots  Capture, list and compare content-addressed screenshots retained in the evidence store
  help         Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## nzw patrol

```text
Run an autonomous recurring web quality patrol requiring only a target URL or `--targets`

Usage: nzw patrol [OPTIONS] [URL]

Arguments:
  [URL]
          Target HTTP or HTTPS URL to patrol (omit when using `--targets`)

Options:
  -c, --config <CONFIG>
          Optional TOML configuration file (`[budget]`, `[policy]`, `[models]`)

      --targets <TARGETS>
          Path to a portfolio TOML file (`applications.toml`)

      --browser
          Enable selective Level 2 headless browser diagnostics on deep samples

      --ai
          Opt in to AI specialist and `KommandantZwerg` escalation (never enabled by ambient API keys)

      --memory-dir <MEMORY_DIR>
          Directory for persistent application memory (defaults to `.nzw/memory`)

          [default: .nzw/memory]

      --max-pages <MAX_PAGES>
          Maximum pages actively inspected per patrol

          [default: 10]

      --allow-private
          Allow loopback and private network targets (for local testing only)

  -f, --format <FORMAT>
          Output format

          Possible values:
          - text
          - json
          - markdown
          - html
          - sarif
          - llm
          - junit
          - github
          - sitemap
          - llms
          - handoff:  Deterministic remediation handoff envelopes / grouped fix batches (ADR 0066)

          [default: text]

      --audience <AUDIENCE>
          Target stakeholder perspective for Markdown output

          [default: technical]
          [possible values: pm, po, cto, technical]

      --tui
          Launch the interactive Zwergenleitstand TUI workbench for this patrol

  -h, --help
          Print help (see a summary with '-h')
```

## nzw probe

```text
Test whether one identity can read a resource of another (active, needs a probe file).

Sends `GET` requests with the credentials of the identities named in the file, only to its origin and path prefixes. Run it only against an application you are authorised to test.

Usage: nzw probe [OPTIONS] <FILE>

Arguments:
  <FILE>
          TOML file with the scope, the identities and the probes

Options:
  -f, --format <FORMAT>
          Output format

          [default: text]
          [possible values: text, json]

  -o, --output <OUTPUT>
          Optional file path to write the rendered output

      --allow-private
          Allow loopback, private network and unencrypted `http` origins

  -h, --help
          Print help (see a summary with '-h')
```

## nzw report

```text
Present a stored Patrol, Investigation, or Audit JSON/JSONL report

Usage: nzw report [OPTIONS] <FILE>

Arguments:
  <FILE>
          Path to stored JSON or JSONL report file

Options:
  -f, --format <FORMAT>
          Output format

          Possible values:
          - text
          - json
          - markdown
          - html
          - sarif
          - llm
          - junit
          - github
          - sitemap
          - llms
          - handoff:  Deterministic remediation handoff envelopes / grouped fix batches (ADR 0066)

          [default: text]

  -o, --output <OUTPUT>
          Optional file path to write the rendered report

      --audience <AUDIENCE>
          Target stakeholder perspective for Markdown output

          [default: technical]
          [possible values: pm, po, cto, technical]

      --source-repo <SOURCE_REPO>
          Optional local source repository root for read-only, bounded correlation on `--format handoff` (ADR 0067)

  -h, --help
          Print help (see a summary with '-h')
```

## nzw tui

```text
Launch Zwergenleitstand, the interactive Ratatui investigation workbench

Usage: nzw tui [OPTIONS] [URL]

Arguments:
  [URL]  Optional target HTTP or HTTPS URL to audit or investigate immediately

Options:
      --report <REPORT>              Optional path to a saved JSON report (`AuditReport`, `InvestigationReport`, or `PatrolReport`) to explore offline
      --history <HISTORY>            Optional path to a JSONL audit history file for offline regression analysis
  -o, --output <OUTPUT>              Optional default output path when saving reports from the workbench (`w`)
  -m, --mode <MODE>                  Initial diagnostic mode (`check`, `scan`, `investigate`, `patrol`) [default: check] [possible values: check, scan, investigate, patrol]
      --browser                      Enable Level 2 headless Chromium collection (`BrowserZwerg` & `GestaltungsZwerg`)
      --axe                          Enable Level 2 `axe-core` collection (`ZugänglichkeitsZwerg`)
      --lighthouse                   Enable Level 2 Lighthouse collection (`LeistungsZwerg`)
      --allow-private                Allow loopback and private network targets (for local testing only)
      --config <CONFIG>              Optional path to a TOML configuration file
      --monochrome                   Force monochrome rendering (`NO_COLOR` mode)
      --high-contrast                Force high-contrast rendering
      --ascii                        Force ASCII-only borders and indicators
      --memory-dir <MEMORY_DIR>      Directory for persistent patrol memory shared with `nzw patrol` (defaults to `.nzw/memory`) [default: .nzw/memory]
      --evidence-dir <EVIDENCE_DIR>  Directory for the application-wide evidence store written by reconnaissance crawls [default: .nzw/evidence]
      --max-pages <MAX_PAGES>        Page bound for reconnaissance crawls launched from the workbench [default: 50]
      --max-depth <MAX_DEPTH>        Link-following depth bound for reconnaissance crawls [default: 2]
  -h, --help                         Print help
```

## nzw mcp

```text
Start an MCP (Model Context Protocol) JSON-RPC 2.0 stdio server

Usage: nzw mcp [OPTIONS]

Options:
      --allow-private                Allow loopback and private network targets for all MCP tool calls
      --evidence-dir <EVIDENCE_DIR>  Directory holding `evidence.db`, which the tools that read through the Workbench service use. A tool call cannot change it [default: .nzw/evidence]
  -h, --help                         Print help
```
