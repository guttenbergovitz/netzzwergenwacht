+++
title = "Quick start"
description = "Run a single-page audit, crawl a site, inspect evidence in Zwergenleitstand, compare two runs, audit localhost and optionally connect an LLM provider."
weight = 3
+++

This guide walks through a complete first session in about five minutes. No API key, browser or external tool is required for the deterministic core.

## 1. Check your environment

```bash
nzw doctor
```

You should see `ready` for the core CLI checks. Optional instruments (`chromium`, `node`, `axe`, `lighthouse`, `vnu`, `testssl`) may report `missing` or `optional` without blocking Level 1 HTTP/TLS audits.

## 2. Audit one page

```bash
nzw check https://example.org
```

By default, `nzw check`:

- validates the target against `TargetPolicy` (refusing private, loopback and link-local addresses unless `--allow-private` is passed),
- collects HTTP and TLS observations,
- evaluates the deterministic rule catalogue (**323 rules**, skipping browser-only checks honestly when no browser is enabled),
- prints a human-readable summary and records the run in `.nzw/evidence`.

The command exits with `1` when any unwaived finding of severity `low` or higher is raised (`informational` never fails the gate). Pass `--fail-on high` to restrict the gate to `high` and `critical` findings:

```bash
nzw check https://example.org --fail-on high
```

See [Exit codes](@/reference/exit-codes.md) for the full contract (`0` pass, `1` findings, `2` error, `3` insufficient evidence).

## 3. Scan an application

```bash
nzw scan https://example.org --max-pages 50
```

A scan follows same-origin links within explicit page, depth and time bounds, fetches shared subresources once, writes disposable per-page staging checkpoints under `.nzw/evidence/.staging/` and reports exactly how much of the discovered surface was analysed.

If your target is a JavaScript SPA that inserts links after hydration, opt in to rendered crawling (requires Chromium and Node.js 22+):

```bash
nzw scan https://example.org --max-pages 20 --strategy rendered --browser
```

## 4. Explore the result in Zwergenleitstand

Every `check` and `scan` stores its evidence under `.nzw/evidence` in the current working directory. Open the interactive terminal workbench to browse domains, findings, source excerpts and history:

```bash
nzw tui
```

You can also inspect a saved JSON/JSONL report offline without touching the network:

```bash
nzw check https://example.org -f json -o baseline.json
nzw tui --report baseline.json
```

See [Terminal workbench](@/user-guide/terminal-workbench.md) for the keymap and Mission Review overlay.

## 5. Verify a fix symmetrically

Save a baseline before a change, re-audit after deploying it and compare the two runs:

```bash
nzw check https://example.org -f json -o baseline.json
# deploy your fix
nzw check https://example.org -f json -o current.json
nzw diff baseline.json current.json
```

Or combine re-audit and comparison in one step:

```bash
nzw verify https://example.org --baseline baseline.json
```

A finding whose rule was skipped, unavailable or absent on either side is reported as **`unverified`**, never as `resolved` or `new`. If `unverified_count > 0` and there are no new findings, `nzw diff` exits with `3` (`Insufficient evidence`) rather than `0`.

## 6. Audit a local development server

Loopback and private IP addresses are refused by default to prevent accidental SSRF. Validate a URL without sending any traffic first:

```bash
nzw validate http://127.0.0.1:3000
nzw check http://127.0.0.1:3000 --allow-private
```

## 7. Optional: connect a language model provider

Deterministic audits never need a model. If you want `nzw investigate` or `nzw patrol --ai`, configure a provider route via environment variables or a non-secret account profile:

```bash
# Option A: environment variables
export NZW_LLM_API_KEY="sk-..."
nzw investigate https://example.org --objective "Assess release readiness"

# Option B: remembered non-secret profile (stores env var name or command, never the key)
nzw auth login openai --account work --method key --env OPENAI_API_KEY --model gpt-4o-mini
nzw auth list
```

See [LLM provider authentication](@/user-guide/llm-auth.md) and [Configuration](@/getting-started/configuration.md) for supported providers (including Ollama, OpenCode Go, Kimi and Google AI Studio).

## Where to go next

- Learn every CLI command and output format: [Command line](@/user-guide/command-line.md).
- Wire quality gates into CI: [Use it in CI](@/user-guide/ci.md).
- Enable browser and external collectors safely: [Diagnostic instruments](@/getting-started/instruments.md).
- Connect coding agents through MCP: [MCP for agents](@/user-guide/mcp.md).
- Check what leaves your network: [Security and privacy](@/user-guide/security-and-privacy.md).
