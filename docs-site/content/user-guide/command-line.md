+++
title = "Command line"
description = "All 16 nzw subcommands, output formats, audience views, symmetric diffs, ignore files, waivers and common workflows."
weight = 1
+++

`nzw` exposes 16 subcommands over one deterministic engine. The exact generated `--help` text for every command lives in [Commands](@/reference/commands.md); exit codes are detailed in [Exit codes](@/reference/exit-codes.md).

## Subcommands overview

| Command | Requires LLM? | Use |
| --- | --- | --- |
| `nzw check URL` | No | Bounded deterministic audit of one page |
| `nzw batch FILE` | No | Deterministic audit of a list of URLs (one per line; `#` starts a comment) |
| `nzw scan URL` | No | Bounded same-origin crawl with shared subresource acquisition, warm revalidation, durable JSONL staging and explicit coverage partition |
| `nzw diff BASELINE CURRENT` | No | Symmetric comparison of two saved JSON/JSONL reports (distinguishes `new`, `resolved`, `persistent` and `unverified`) |
| `nzw verify URL --baseline FILE` | No | Re-audit a target and classify baseline findings as `resolved`, `persistent` or `unverified` |
| `nzw evidence verify BUNDLE` | No | Verify an exported evidence ZIP bundle offline without extracting it (`ADR 0059`) |
| `nzw probe FILE` | No | Explicitly authorised cross-identity `GET` access-control checks (`ADR 0051`) |
| `nzw auth <login\|list\|switch\|logout>` | No | Manage non-secret LLM provider account profiles (never stores plaintext secrets on disk; `ADR 0064`) |
| `nzw investigate URL` | Yes | Hypothesis-driven `KommandantZwerg` investigation over deterministic evidence |
| `nzw patrol [URL]` | Opt-in (`--ai`) | Local recurring patrol with persistent memory in `.nzw/memory` |
| `nzw report FILE` | No | Render a saved Patrol, Investigation or Audit JSON/JSONL report (supports `--audience`) |
| `nzw validate URL` | No | Validate a target URL against `TargetPolicy` and SSRF checks without sending any request |
| `nzw doctor` | No | Report available instruments, sandbox warnings, configuration status and credential source labels |
| `nzw config show` | No | Print effective TOML configuration with credentials redacted |
| `nzw tui [URL]` | No | Launch the `Zwergenleitstand` terminal workbench |
| `nzw mcp` | No | Start the MCP JSON-RPC 2.0 stdio server for coding agents |

## Output formats and audience views

Reports go to standard output unless `-o` / `--output` is supplied. `-f` / `--format` selects one of 11 formats:

| Format | Best for |
| --- | --- |
| `text` | Human inspection in a terminal (default) |
| `json` | Machine consumption, baselines for `nzw diff` / `nzw verify`, orchestrator import |
| `markdown` | Pull-request summaries, handoffs and stakeholder briefs |
| `html` | Self-contained shareable report |
| `sarif` | GitHub Code Scanning and SARIF viewers |
| `junit` | CI test-report views (waived and below-threshold findings emit `<skipped/>`) |
| `github` | GitHub Actions workflow log annotations |
| `llm` | Compact evidence-first summary sized for language models |
| `sitemap` | Discovered URL inventory |
| `llms` | Machine-readable site overview for LLM tooling |
| `handoff` | Deterministic remediation handoff envelopes (`check`/`report` JSON) or grouped fix batches (`scan` Markdown, `ADR 0066`) |

Stakeholder `--audience` views (`pm`, `po`, `cto`, `technical`) are available on `nzw investigate`, `nzw patrol` and `nzw report`:

```bash
nzw check https://example.org -f json -o audit.json
nzw check https://example.org -f markdown --fail-on high -o audit.md
nzw report audit.json -f markdown --audience cto
nzw scan https://example.org -f html -o scan.html
```

Note that `nzw report` supports `json`, `markdown`, `llm` and `html` for investigation reports; CI/discovery formats (`sarif`, `junit`, `github`, `sitemap`, `llms`) return exit `2` on investigation reports.

## Scanning, revalidation and recovery

`nzw scan` crawls same-origin pages inside explicit bounds (`--max-pages`, `--max-depth`, `--audit-timeout-secs`):

```bash
# Fast HTTP-only crawl
nzw scan https://example.org --max-pages 50 --strategy http

# Rendered SPA crawl (honoured even with --no-auto-instruments)
nzw scan https://example.org --max-pages 20 --strategy rendered --browser

# Custom evidence store location
nzw scan https://example.org --max-pages 50 --evidence-dir ./ci-evidence
```

During a crawl, completed pages are flushed every `64` pages into an owner-only disposable JSONL staging file under `<evidence_dir>/.staging/`. If the process is killed mid-run, rerunning with the same target and store can reuse staged pages that are within the 24-hour TTL (`STAGED_PAGE_TTL_SECS = 86_400`) and match the current scope and `CACHE_RULES_VERSION = 3`. See [Evidence store and bundles](@/user-guide/evidence-bundles.md) for the exact recovery guarantees.

## Symmetric comparison (`diff` and `verify`)

```bash
nzw check https://example.org -f json -o baseline.json
# change the application
nzw check https://example.org -f json -o current.json
nzw diff baseline.json current.json
```

`diff` checks `evaluated_rules` (`Passed`/`Failed`) on **both** sides:

- A finding whose rule was skipped, unavailable or absent in `baseline` becomes **`unverified`**, not `new`.
- A finding whose rule was skipped, unavailable or absent in `current` becomes **`unverified`**, not `resolved`.
- In crawl diffs, baseline findings on removed or unanalysed pages are **`unverified`**, not `resolved`.
- Cancelled audits (either baseline or current) and runs whose HTTP collection was neither `Captured` nor `Partial` are rejected as not comparable (exit `2`).
- When `new_count == 0` and `unverified_count > 0`, `nzw diff` exits **`3`** (`Insufficient evidence`), never `0`.

`nzw verify` performs the re-audit and symmetric comparison in one command:

```bash
nzw verify https://example.org --baseline baseline.json
```

## Leaving rules or paths out of a scan

`nzw scan` reads `.nzwignore` from the current directory, or the file passed via `--ignore-file`. Each non-empty line is either a rule identifier (a trailing `*` matches a prefix) or a URL pattern starting with `/`, `http://` or `https://`. `#` starts a comment:

```text
sec.headers.*
such.meta.description
/legacy/
```

Use `--rule-include` and `--rule-exclude` on the command line for ad-hoc overrides. All 320 rule identifiers are listed in [Rules](@/reference/rules.md).

## Quality profiles and waivers

Pass a TOML configuration (`--config nzw.toml`) or versioned quality profile (`--profile nzw-profile.toml`) to set thresholds and time-bounded waivers:

```bash
nzw check https://example.org --profile nzw-profile.toml --fail-on high
```

Missing or invalid quality profiles fail immediately before any network request is made (exit `2`). See [Configuration](@/getting-started/configuration.md) for waiver syntax.

## Offline validation and configuration checks

```bash
nzw validate https://example.org       # check TargetPolicy without sending traffic
nzw doctor                             # check instruments, sandbox flag and config
nzw config show                        # print effective config with secrets redacted
```
