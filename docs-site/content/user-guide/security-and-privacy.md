+++
title = "Security and privacy"
description = "What is validated, what leaves your network, how probes and credentials are bounded and what remains planned."
weight = 7
+++

NetzZwergenWacht is an external auditing tool. It makes requests to systems you do not control,
reads untrusted content, and — when you configure one — sends diagnostic material to a language
model provider. This page states what happens to that data so the choice stays yours.

## Target validation and DNS pinning

Every target is validated before any request is made. Only `http` and `https` are accepted, hostnames
are resolved and checked against `TargetPolicy`, and private, loopback and link-local addresses are
rejected unless you explicitly pass `--allow-private` or set `[policy] allow_private = true`.
HTTP clients pin connections to the resolved, validated addresses at dial time to reduce DNS
rebinding risk.

`nzw validate <url>` performs the same validation without fetching anything, which is the safe way to
check a policy decision.

## Active access-control probes (`nzw probe`)

- `check`, `scan`, `investigate`, `patrol` and MCP tools never start active cross-identity probes.
- Only `nzw probe <file>` sends authenticated `GET` requests, restricted to the probe file's origin
  and path prefixes. Redirects are not followed.
- Probe credential environment variable names must start with `NZW_PROBE_`; values are never stored
  in evidence or reports. Plain `http` probe origins are restricted to loopback/private addresses
  even with `--allow-private`.
- Rate limits (`429`) and WAF/browser challenges yield `Inconclusive`, never `Enforced`.

See [Access-control probes](@/user-guide/access-control-probes.md) for the full contract.

## What leaves your network

| Destination | Data | When |
| --- | --- | --- |
| The target host | Ordinary HTTP requests from the collector | Always, for every audited page |
| The target's subresources | Requests issued by the headless browser | Only with browser-backed collection |
| Configured DNS-over-HTTPS resolver | The audited hostname, in a CAA query | Only when `[dns] caa_doh_endpoint` is set |
| Configured model provider | Prompts containing findings, headers, URLs, page text excerpts and citations | Only for `investigate`, `patrol --ai` or `check --ai` |
| Nothing else | — | — |

There is no telemetry, no update check and no implicit external call. Tool discovery in the dynamic
RAG catalogue (ADR 0060) uses an offline feature-hash index by default so model-written search
queries never leave your host.

### Model providers receive diagnostic content

When you configure a provider, the coordinator prompt includes the objective, the target URL,
observations relevant to the current hypothesis, bounded evidence excerpts and specialist responses.
That material goes to the provider's API.

Do not configure an external provider for targets whose content may not leave your network. Use a
local Ollama endpoint, or run deterministic audits only. `nzw config show` lists the resolved endpoint
per dwarf so there is no doubt where a request would go.

## Credentials

- The CLI reads credentials from environment variables named in configuration; it never writes them
  to disk.
- Custom model endpoints (`base_url` / `NZW_LLM_BASE_URL`) must use `https` or loopback `http` and
  do not inherit unrelated default provider API keys without explicit configuration.
- The workbench keeps an entered credential in memory only, scoped to `provider @ endpoint`, masked in
  the interface, excluded from `Debug` output, reports, events, history and patrol memory, and dropped
  when the process exits.
- Subprocesses (Chromium, Lighthouse, `axe`) are started with a restricted environment allow-list, so
  an API key present in your shell is not inherited by a child process.
- `nzw doctor` prints the credential *source* for the coordinator route, never a value.

Clearing a session credential takes effect for the next mission. A provider client that is already
running keeps the credential it was constructed with; cancel the run if that matters.

## Untrusted content and redaction

Page content is treated as hostile:

- HTML is parsed with a real parser; selectors and attribute values are length-bounded.
- Terminal output is sanitised: ANSI escape sequences, C0/C1 control characters, carriage returns,
  backspaces and Unicode bidirectional overrides are stripped before rendering.
- URLs shown in the interface have credentials and sensitive query parameters redacted.
- `Set-Cookie` header values are redacted to `name=<redacted>` on collection and in JSON
  serialisation; cookie values are never retained.
- Investigation, synthesis and patrol specialist prompts wrap untrusted fields in per-run 128-bit
  cryptographic nonce delimiters (`<evidence-{token}>...</evidence-{token}>`,
  [ADR 0052](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0052-nonce-framed-untrusted-model-input.md)),
  neutralise spoofed tags and control/`BiDi` characters, count `boundary_spoof_attempts`, enforce
  `8 KiB`/`32 KiB` byte budgets with explicit truncation metadata, and keep hypothesis/anomaly text
  out of specialist system prompts. Nonce tokens are never persisted in reports or snapshots.
- MCP responses place target-derived text under an `untrusted` object. That labels it as data; it
  does not prevent a language model from following instructions inside that text.

## Browser sandbox

The browser runs with its sandbox enabled. `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX` exists for containerised
CI environments where the sandbox cannot start; it must not be set on a normal workstation, and it is
never enabled by configuration files or defaults.

## Evidence retention

Serialised `AuditReport` and `EvidenceSnapshot` JSON no longer include raw `http.body_text` by
default: bodies stay in memory for analysis and are dropped before persistence, so reloaded snapshots
report body-dependent offline checks as `Unavailable` rather than empty passes. Patrol memory under
`.nzw/memory` stores page URLs, template fingerprints, findings and anomaly history, not full page
bodies. Delete stored reports and `.nzw/evidence` when the audited content is sensitive.

## Honest reporting

Automated checks — accessibility especially — detect a bounded set of machine-detectable conditions.
They are not proof of WCAG or European Accessibility Act compliance, and NetzZwergenWacht does not
claim that they are. Temporal associations observed during a behavioural probe are reported as
associations, not as causal explanations.
