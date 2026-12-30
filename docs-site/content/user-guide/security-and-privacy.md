+++
title = "Security and privacy"
description = "Target validation, DNS pinning, egress boundaries, credentials, redaction, nonce framing, browser sandbox, staging files and retention."
weight = 7
+++

NetzZwergenWacht is an external auditing engine. It sends requests to systems you do not control, parses hostile content and — only when you explicitly opt in — sends diagnostic material to a language model provider. This page states what happens to that data and where explicit security boundaries stop.

## Target validation and DNS pinning

Every target URL is validated before any request is sent:

- Only `http` and `https` schemes are accepted.
- Hostnames are resolved and checked against `TargetPolicy`. Private, loopback, link-local and reserved addresses are rejected unless you explicitly pass `--allow-private` or set `[policy] allow_private = true`.
- Built-in HTTP and TLS clients **pin connections to the resolved, validated IP addresses at dial time**, mitigating DNS-rebinding TOCTOU attacks.
- `nzw validate <url>` runs the exact same validation without issuing any network request.

## Instrument egress boundaries (`PublicOnly`)

| Instrument | Protection under `PublicOnly` | Remaining limit |
| --- | --- | --- |
| Built-in HTTP & TLS | Dial-time IP pinning | None beyond OS routing |
| Headless Chromium (CDP harness) | CDP `Fetch` guard inspects subresources, secondary targets and WebSockets; fails closed on DNS errors, never caches `allowed`, blocks mapped/hex loopback | Requires Node.js 22+ and Chromium |
| `testssl.sh` | Pre-spawn validation + `--ip` pinning to the validated address (no second DNS lookup) | External binary behaviour outside `--ip` |
| Lighthouse | Pre-spawn validation + host-resolver blocks (`localhost`, internal suffixes, `*.corp ~NOTFOUND`), `--disable-background-networking`, `--disable-component-update`, `--disable-extensions`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` | **No DNS-pinning egress proxy** for subresources |
| `axe-core` | Pre-spawn validation of the top-level target URL | **No DNS-pinning egress proxy** for subresources |

Do not run `--axe` or `--lighthouse` against hostile targets from a network with sensitive internal services unless container or OS egress firewalling blocks private ranges independently.

## Active access-control probes (`nzw probe`)

- `check`, `scan`, `investigate`, `patrol` and MCP tools **never** start active cross-identity probes.
- Only `nzw probe <file>` sends authenticated `GET` requests, bounded strictly to the declared origin and path prefixes. Redirects are never followed.
- Credential environment variable names must start with `NZW_PROBE_`; values are never written to evidence or reports.
- Plain `http://` probe origins are restricted to loopback or private addresses even with `--allow-private`.
- Rate limits (`429`) and WAF/browser challenges stop further probing and yield `INCONCLUSIVE`, never `ENFORCED`.

See [Access-control probes](@/user-guide/access-control-probes.md) for the full contract.

## What leaves your network

| Destination | Data sent | When |
| --- | --- | --- |
| The target host | Standard HTTP/TLS requests | Every audited page |
| Target subresources | Requests issued by the headless browser or optional external instruments | Only when browser, `axe` or Lighthouse is enabled |
| Configured DoH resolver | Audited hostname in a CAA query | Only when `[dns] caa_doh_endpoint` is set |
| Configured LLM provider | Objective, target URL, findings, headers, bounded excerpts and specialist responses | Only for `investigate`, `patrol --ai` or explicitly opted-in AI commands |
| Loopback embedder | Tool discovery search queries | Only when `[embedder]` / `--embedder-url` is explicitly configured (public hosts rejected) |
| Nothing else | — | — |

There is no telemetry, no update check and no implicit external call. Tool discovery in the dynamic RAG catalogue (`ADR 0060`) defaults to an offline feature-hash index.

Do not configure a remote LLM provider for targets whose content must stay on-premises. Use a local Ollama endpoint or deterministic audits only. Run `nzw config show` to inspect effective endpoints before running an AI workflow.

## Credentials

- **No plaintext `auth.json`:** `nzw auth` (`ADR 0064`) stores non-secret profile metadata only (`auth-profiles.toml`, written atomically with mode `0o600`). API keys and tokens are never written to disk; OS keyring persistence is planned (`ADR 0064`), and today `nzw auth login --method key` refuses honestly when no `--env` variable is named.
- **No shell expansion for `--method command`:** command credentials are executed directly as argv without a shell.
- **Strict endpoint scoping:** custom `base_url` / `NZW_LLM_BASE_URL` values must use `https://` or loopback `http://`, and credentials are scoped to `(provider, base_url)`. OpenCode-specific headers (`x-opencode-session`) are matched strictly by parsed host (`is_opencode_host`), never substring matching.
- **Session-only TUI credentials:** credentials entered in `Zwergenleitstand` live in memory only, are masked in the UI, excluded from `Debug` output, reports, events and patrol memory, and dropped on exit.
- **Restricted subprocess environment:** Chromium, Lighthouse, `axe`, `vnu` and `testssl.sh` run with `env_clear()` plus `SUBPROCESS_ENV_ALLOW_LIST`, preserving explicit overrides only for allow-listed keys. Shell LLM API keys never leak to child processes.
- **Doctor hygiene:** `nzw doctor` prints credential *source* labels, never secret values.

Clearing a session credential takes effect on the next mission; an already-running client keeps the credential it was constructed with until cancelled or finished.

## Untrusted content and redaction

Page content is treated as hostile:

- HTML is parsed with a real parser (`scraper`); selectors and attribute values are length-bounded.
- Terminal output strips ANSI escape sequences, C0/C1 control characters, carriage returns, backspaces and Unicode bidirectional overrides before rendering.
- Displayed URLs redact credentials and sensitive query parameters.
- `Set-Cookie` header values are redacted to `name=<redacted>` on collection and in JSON serialisation; raw cookie values are never retained.
- Investigation, synthesis and patrol specialist prompts wrap untrusted fields in per-run 128-bit cryptographic nonce delimiters (`<evidence-{token}>...</evidence-{token}>`, `ADR 0052`), neutralise spoofed tags and control/`BiDi` characters, count `boundary_spoof_attempts`, enforce `8 KiB` / `32 KiB` byte budgets with explicit truncation metadata and exclude untrusted hypothesis text from specialist system prompts. Nonce tokens are never persisted.
- MCP responses isolate target-derived text under an `untrusted` object (labelling data clearly, though not guaranteeing immunity to model prompt injection).

## Browser sandbox and interactive probes

- Chromium runs with its OS sandbox **enabled by default**. `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=1` is strictly for constrained container CI environments where sandboxing cannot start; `nzw doctor` warns explicitly whenever it is set.
- Interactive browser clicks (for example cookie-banner reject probes) are **disabled by default** unless `NZW_ALLOW_INTERACTIVE_PROBES=1` is explicitly supplied.

## Evidence retention and staging files

- Serialised `AuditReport` and `EvidenceSnapshot` JSON omit raw `http.body_text` by default: bodies stay in memory for analysis and are dropped before persistence. Reloaded snapshots report body-dependent offline checks as `Unavailable` rather than empty passes.
- Disposable crawl staging files under `<evidence_dir>/.staging/` are written with owner-only permissions and unlinked after final persistence succeeds. Staged pages expire after 24 hours (`STAGED_PAGE_TTL_SECS = 86_400`).
- Patrol memory under `.nzw/memory` retains URLs, template fingerprints, findings and anomaly history, not full page bodies.
- Delete `.nzw/evidence`, `.nzw/memory` and saved reports when auditing sensitive targets.

## Honest reporting

Automated checks — accessibility especially — detect a bounded set of machine-detectable conditions. They are **not** proof of WCAG or European Accessibility Act (EAA) legal compliance. Temporal associations observed during behavioural probes are reported as associations, not causal proof.
