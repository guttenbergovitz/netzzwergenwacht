+++
title = "Command line"
description = "Audits, scans, probes, investigations, comparisons and output formats."
weight = 1
+++

| Command | Use |
| --- | --- |
| `nzw check URL` | Deterministic audit of one page |
| `nzw batch FILE` | Audit a list of URLs (one per line; `#` starts a comment) |
| `nzw scan URL` | Bounded same-origin crawl with shared subresource acquisition and coverage partition |
| `nzw diff OLD NEW` | Compare two saved JSON/JSONL reports for regressions |
| `nzw verify URL --baseline FILE` | Re-audit a target and distinguish resolved, persistent and unverified findings |
| `nzw probe FILE` | Explicitly authorised cross-identity `GET` access-control checks (ADR 0051) |
| `nzw investigate URL` | Hypothesis-driven `KommandantZwerg` investigation (requires a configured LLM) |
| `nzw patrol [URL]` | Local recurring patrol with persistent memory in `.nzw/memory` (`--ai` opt-in) |
| `nzw report FILE` | Render a saved audit, investigation or patrol report (supports `--audience`) |
| `nzw validate URL` | Check a target against `TargetPolicy` without sending any request |
| `nzw doctor` | Report available local instruments and configuration status |
| `nzw config show` | Print effective TOML configuration with credentials redacted |
| `nzw tui [URL]` | Launch the `Zwergenleitstand` terminal workbench |
| `nzw mcp` | Start the MCP stdio server for coding agents |

All flags and defaults are generated in the [command reference](@/reference/commands.md).

## Output formats and audience views

Reports go to standard output unless `-o` is supplied. `-f` selects `text`, `json`, `markdown`, `html`, `sarif`, `junit`, `github`, `llm`, `sitemap` or `llms`. Stakeholder `--audience` views (`pm`, `po`, `cto`, `technical`) are available on `nzw investigate`, `nzw patrol` and `nzw report`.

```bash
nzw check https://example.org -f json > audit.json
nzw check https://example.org -f markdown --fail-on high > audit.md
nzw report audit.json -f markdown --audience cto
nzw scan https://example.org -f html -o scan.html
```

## Compare with an earlier run

```bash
nzw check https://example.org -f json > baseline.json
# change the application
nzw check https://example.org -f json > current.json
nzw diff baseline.json current.json
```

A finding that the new run could not check is listed as unverified, never as resolved. `diff` exits with `1` on new findings and with `2` when the two reports cannot be compared, for example because their URLs or scope differ.

## Leave rules or paths out of a scan

`nzw scan` reads `.nzwignore` from the current directory, or the file given by `--ignore-file`. A line is a rule identifier (a trailing `*` matches a prefix), or a URL pattern when it starts with `/`, `http://` or `https://`. `#` starts a comment.

```text
sec.headers.*
such.meta.description
/legacy/
```

`--rule-include` and `--rule-exclude` do the same from the command line. Rule identifiers are in the [rule reference](@/reference/rules.md).
