+++
title = "Diagnostic instruments"
description = "Built-in HTTP/TLS collectors and optional Chromium, axe-core, Lighthouse, vnu and testssl.sh integrations, including binary overrides, interactive probe opt-in and PublicOnly egress limits."
weight = 5
+++

The built-in HTTP and TLS collector runs everywhere with zero external dependencies. All other instruments are opt-in and run as bounded subprocesses with a restricted environment allow-list. Run `nzw doctor` to check what is available on your host.

## Built-in collectors (Level 1)

| Collector | Adds | Requirements |
| --- | --- | --- |
| HTTP collector | Status codes, headers, redirect chains, soft-404 origin baseline, bounded body text, link/asset extraction | Built in; always available |
| TLS collector | Certificate validity, chain, expiry, SANs and negotiated protocol/cipher metadata (`rustls`) | Built in; HTTPS targets only |
| DNS-over-HTTPS CAA | CAA records for the audited hostname | Opt-in: set `[dns] caa_doh_endpoint` in `nzw.toml` |

Every collector reports an explicit `CollectorOutcome` (`Captured`, `Partial`, `Skipped`, `Unavailable` or `Failed`). For example, when a soft-404 baseline cannot be confirmed during origin probing, `netz.http.soft_error` reports `Unavailable` rather than coercing an unconfirmed baseline into `Passed`.

## Optional external instruments (Levels 2 and 3)

| Instrument | Adds | Requirements | Binary override |
| --- | --- | --- | --- |
| Headless Chromium (CDP harness) | Rendered DOM, text fingerprints, request timeline, console errors, geometry, accessibility tree, cookies/storage, responsive comparison and Core Web Vitals observations (`LCP`, `CLS`, `INP` when observed, `LoAF`) | Chromium or Chrome + **Node.js 22+** | `NZW_CHROMIUM_BIN` |
| `axe-core` | Automated WCAG/ARIA accessibility rule violations and passes | `axe` binary (`@axe-core/cli`) | `NZW_AXE_BIN` |
| Lighthouse | Laboratory performance and Web Vitals audit | `lighthouse` binary (resolved from `PATH`) | None (uses `PATH`) |
| `vnu` (Nu HTML Checker) | HTML conformance errors and warnings | `vnu` binary | `NZW_VNU_BIN` |
| `testssl.sh` | Extended TLS protocol and cipher enumeration | `testssl.sh` binary (HTTPS targets only) | `NZW_TESTSSL_BIN` |

Enable instruments explicitly or let `nzw` select available ones:

```bash
nzw check https://example.org --browser --axe --lighthouse
nzw check https://example.org --auto-instruments
```

If an instrument is missing (`ENOENT`) or does not apply (for example `testssl.sh` on plain `http://`), the collector records `Unavailable` — never `0` violations and never `Passed`. Crashes or invalid JSON output record `Failed`, never an empty pass.

## Interactive browser probes

Passive audits leave interactive browser clicks disabled by default so auditing a page does not trigger unintended consent changes, downloads or mutations.

- The CDP harness executes interactive probes (for example clicking a cookie banner's reject button to test whether tracking stops) **only** when `NZW_ALLOW_INTERACTIVE_PROBES=1` is set.
- `run_browser_with_policy` leaves interactive probes off unless the operator explicitly exports `NZW_ALLOW_INTERACTIVE_PROBES=1`.
- Only dedicated opt-in callers (such as `run_browser_with_interactive_probes` in the library test suite) pass that variable explicitly; `apply_restricted_environment` preserves explicit overrides only for keys already in `SUBPROCESS_ENV_ALLOW_LIST`.

## Process isolation and egress boundaries (`PublicOnly`)

All external instruments run inside bounded subprocess groups (with timeout and future-drop process-group kills) and inherit only an explicit allow-list of environment variables (`SUBPROCESS_ENV_ALLOW_LIST`), so shell API keys such as `NZW_LLM_API_KEY` or `OPENAI_API_KEY` are never passed to Chromium, Lighthouse, `axe`, `vnu` or `testssl.sh`.

Under `TargetPolicy::PublicOnly`, each instrument enforces different network protections:

| Instrument | Pre-spawn validation | Subresource / second-DNS protection |
| --- | --- | --- |
| Built-in HTTP & TLS | `TargetPolicy` check | **Pins dial-time IP** to the validated resolution (prevents DNS rebinding TOCTOU). |
| Headless Chromium (CDP harness) | `TargetPolicy` check | **CDP Fetch guard** inspects subresources, secondary targets and WebSockets; fails closed on DNS errors, never caches `allowed`, and blocks mapped/hex loopback literals. |
| `testssl.sh` | Rejects loopback/private and non-HTTPS targets before spawn | **Pins connection IP via `--ip`** to the pre-validated address, preventing a second DNS resolution. |
| Lighthouse | Rejects loopback/private targets before spawn | Applies host-resolver rules blocking localhost and internal suffixes (`*.corp ~NOTFOUND`), plus `--disable-background-networking`, `--disable-component-update`, `--disable-extensions` and `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`. **Does not** route subresources through a DNS-pinning egress proxy. |
| `axe-core` | Rejects loopback/private targets before spawn | **Does not** route subresources through a DNS-pinning egress proxy. |

> **Known egress limitation:** under `PublicOnly`, a hostile audited page can still instruct `axe-core` or Lighthouse's internal browser to request a private IP literal or DNS-rebound hostname. Do not run `--axe` or `--lighthouse` against untrusted hostile targets from inside a sensitive internal network without external OS/container egress firewalling.

## Browser sandbox in containers

Chromium runs with its OS sandbox **enabled by default**. Setting `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=1` disables the sandbox and is intended only as a last resort in constrained CI containers where the sandbox cannot start. `nzw doctor` emits an explicit warning whenever `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=1` is set.

## When to use `--strategy rendered`

During `nzw scan`, `--strategy` controls how links are discovered and pages are fetched:

- `http` (default): fast HTTP-only crawling using the built-in collector.
- `rendered`: renders each crawled page with headless Chromium so client-side JavaScript links (SPAs) are discovered. Always honoured even when `--no-auto-instruments` is passed.
- `auto`: chooses strategy based on target observations and available instruments.

See [Benchmarks and evaluation](@/developer-guide/benchmarks-and-evaluation.md) for measured resource differences between HTTP and rendered scans on synthetic fixtures.
