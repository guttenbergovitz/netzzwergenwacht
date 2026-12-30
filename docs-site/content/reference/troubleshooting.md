+++
title = "Troubleshooting"
description = "Practical symptom-to-fix entries organised by installation, Docker sandbox, target policy, instruments, scanning/recovery, diffs, LLM auth, probes and workbenches."
weight = 6
+++

Find the symptom or message you see and follow the matching entry.

## Installation and Docker

### `nzw doctor` warns about `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=1`

The Chromium OS sandbox is disabled in your environment. Unset `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX` on workstations and normal servers. Use it only in constrained CI containers where Chromium cannot start with sandboxing enabled, and treat that container as less isolated.

### Chromium crashes immediately inside Docker

Increase shared memory when running the `full` image:

```bash
docker run --rm --shm-size=1gb guttenbergovitz/netzzwergenwacht:main check --auto-instruments https://example.org
```

### `node` or `chromium` shows `missing` in `nzw doctor`

Level 1 HTTP/TLS audits still work without them. For rendered audits (`--browser`, `--strategy rendered`), install Chromium and **Node.js 22 or newer** (required for built-in `WebSocket` and `fetch`). Set `NZW_CHROMIUM_BIN` if Chromium is outside `PATH`.

## Target validation and DNS/TLS

### `nzw check http://127.0.0.1:3000` is refused with exit `2`

Loopback, private and link-local addresses are blocked by default (`TargetPolicy::PublicOnly`). Add `--allow-private` for local development servers, or test policy decisions offline with `nzw validate http://127.0.0.1:3000`.

### `testssl.sh` reports `Unavailable`

`testssl.sh` is optional, applies only to `https://` targets and is resolved via `NZW_TESTSSL_BIN` or `PATH`. On plain `http://` targets it correctly reports `Unavailable`.

## Instruments and browser probes

### `axe-core` or `lighthouse` does not pick up `NZW_LIGHTHOUSE_BIN`

Only `NZW_CHROMIUM_BIN`, `NZW_AXE_BIN`, `NZW_VNU_BIN` and `NZW_TESTSSL_BIN` exist. `lighthouse` is resolved from `PATH`.

### Cookie banner rejection probe does not click the reject button

Interactive probes are disabled by default during passive audits. Set `NZW_ALLOW_INTERACTIVE_PROBES=1` only when you intentionally want the CDP harness to perform interactive clicks on a target you own or are authorised to test.

### `netz.http.soft_error` is `Unavailable` instead of `Passed`

The origin soft-404 probe could not confirm a baseline (for example timeout or inconsistent probe responses). NetzZwergenWacht intentionally refuses to treat an unconfirmed baseline as a passing check.

## Scanning, cache and recovery

### A resumed `nzw scan` re-fetched pages instead of reusing `.staging/`

Staged pages are discarded and re-fetched when any of the following changed:

- staged data is older than **24 hours** (`STAGED_PAGE_TTL_SECS = 86_400`),
- `CACHE_RULES_VERSION` changed (currently `3`),
- target scope or strategy changed,
- the entry was `PartiallyInvestigated` or had `report: None`.

### Staged recovery fails with an `InvalidData` error

An **interior** JSONL line in `<evidence_dir>/.staging/` is corrupt (only a torn trailing line from a mid-write `SIGKILL` is tolerated). Remove the corrupt file under `.staging/` and run a fresh scan.

### Large scan stopped during persistence with `store_error`

Persistence hit `--audit-timeout-secs` and yielded cleanly instead of hanging. The run is intentionally not recorded as complete. Raise `--audit-timeout-secs` or lower `--max-pages`.

### `nzw scan --strategy rendered` seemed to ignore rendered links

Ensure `--strategy rendered` is passed explicitly and both Chromium and Node.js 22+ report `ready` in `nzw doctor`. Modern versions honour `--strategy rendered` even alongside `--no-auto-instruments`.

## Comparisons (`nzw diff` and `nzw verify`)

### `nzw diff` exits `3` instead of `0`

`new_count` is `0`, but `unverified_count > 0`: at least one rule was skipped, unavailable or missing on one side (or a baseline page disappeared from the current crawl). Run both audits with the same instruments and rule version.

### `nzw diff` exits `2` (`not compared`)

One of the reports was cancelled, failed HTTP collection (neither `Captured` nor `Partial`), or describes a different URL/scope. Re-capture both baselines cleanly.

### Many `resolved` + `new` findings appeared after upgrading `nzw`

A rule ID split (such as `such.meta.title_length` splitting from `such.meta.title` in `0.5.0-alpha.1`, `CACHE_RULES_VERSION = 3`) breaks direct comparison against older baselines. Regenerate your baseline with the new version.

## LLM providers and `nzw auth`

### `nzw investigate` exits `2` with `agentic investigation not completed`

No LLM model route is configured. The deterministic baseline still ran, persisted and rendered first (`ADR 0026` Option A). Configure `NZW_LLM_API_KEY` (or `OPENCODE_API_KEY` / `OPENAI_API_KEY` / Ollama) or a profile via `nzw auth`.

### `nzw auth login openai --method key` fails without `--env`

OS keyring persistence is planned (`ADR 0064`), and `nzw` refuses to write plaintext keys to disk. Pass `--env OPENAI_API_KEY` (or use `--method command` or Ollama).

### `nzw auth login ... --method device` fails

Optional RFC 8628 Device Authorization Flow is not yet implemented. Use `--method key --env <VAR>` or `--method command`.

### OpenCode Go requests fail authentication or routing

Ensure `--base-url` uses the official OpenCode Go endpoint (`https://opencode.ai/inference/go/openai/v1` or legacy `https://opencode.ai/zen/go/v1`) and `OPENCODE_API_KEY` is exported. Optionally set `OPENCODE_SESSION_ID`; otherwise `nzw` supplies `ses_nzw_<pid>`.

## Access-control probes and MCP

### `nzw probe` returns `INCONCLUSIVE` (exit `3`)

Either the origin rate-limited (`429` / limit headers), a WAF/browser challenge fired, the control check for the second account failed (expired session?), or a redirect/generic `200` did not match `[refusal]`. Inspect the JSON report's reason field — it never leaks body text or credentials.

### Coding agent cannot read a run via `nzw mcp`

Check that `--evidence-dir` matches the directory where `nzw scan` or `nzw check` stored `.nzw/evidence`. Tools reject any path outside `--evidence-dir`.

## Workbenches

### `nzw-desktop` fails to build from workspace default command

`nzw-desktop` is intentionally outside default workspace members because it requires native webview libraries. Build and check it with `task desktop:check`.
