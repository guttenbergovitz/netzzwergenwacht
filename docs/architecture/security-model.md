# Security Model

> **Status**: Target Design.

Auditing external websites involves handling untrusted network responses, untrusted DOM/JS content, and potentially sensitive active checks.

## 1. Passive vs. Active Auditing

- **Default (Passive)**: Standard HTTP GET/HEAD requests, TLS handshake inspection, and headless browser rendering of publicly accessible pages without dispatching application events. `TargetPolicy::PublicOnly` blocks loopback, link-local and private targets unless `--allow-private` (or `policy.allow_private = true` for local testing) is explicitly set.
- **Active Security Testing** — there is no global `--active-scan` flag; each active surface has its own explicit boundary:
  - **Cross-identity access probes (`nzw probe <file>`, ADR 0051)**:
    - Run only by invoking `nzw probe` directly; `check`, `scan`, `investigate`, `patrol` and MCP tools never start them.
    - Scope comes from the probe file: one origin, allowed path prefixes, named identities and expected resource markers. Requests outside scope are refused before sending.
    - Only `GET` requests are sent and redirects are never followed (`Location` is inspected transiently only to classify same-origin sign-in refusals).
    - Credentials are read only from environment variables whose `value_env` names start with `NZW_PROBE_` and are never stored in evidence or reports. Plain `http` origins require `--allow-private` and are restricted to loopback/private addresses.
    - HTTP `429`/rate-limit signals and WAF/browser challenges abort the pass as `Inconclusive`, never as `Enforced`. Positive controls must succeed with resource markers and without declared `refusal.body_markers`; violations require repeatability on a second pass. A probe file records operator-declared scope, not proof of application-owner consent.
  - **Active browser interaction probes (ADR 0018)**: passive observation is the default; clicks run only when explicit policy permits, against a bounded candidate set (default: native `details > summary` disclosure outside forms/links without application ARIA toggle roles), with network blocking during the probe where the browser protocol supports it and bounded observation windows. Outcomes describe correlation within the window, never proven causation.
  - **Port scanning, directory brute-forcing and generic endpoint enumeration** remain outside default `check`/`scan` and are not enabled by any `--active-scan` switch.

## 2. Untrusted Content Handling

- External HTML, headers, redirects, and console output are treated as hostile/untrusted.
- **SSRF / Internal Network Guardrails**: `AuditTarget` validation and pre-spawn `resolve_and_validate` block loopback, link-local and private RFC1918/ULA ranges across HTTP collection and external instrument adapters (`axe`, `Lighthouse`, `testssl.sh`) unless explicitly permitted for local testing. **Known boundary:** external CLI subprocesses (`axe`, `Lighthouse`, `testssl.sh`) are not routed through a local egress proxy with DNS pinning, so subresource fetches inside `@axe-core/cli`/Lighthouse Chromium and post-validation DNS re-resolution inside `testssl.sh` are not fully pinned (Lighthouse `PublicOnly` additionally passes `--host-resolver-rules` blocking `localhost`, `*.localhost`, `*.local`, `*.internal` and `*.home.arpa`).
- **Response Size Caps**: Prevent memory exhaustion from oversized or compressed-bomb responses.
- **Browser Sandboxing**: Run headless Chromium with isolated temporary profiles and no persistent user cookies/credentials.
- **LLM Prompt Injection**: Untrusted page content is never trusted as instructions (see `docs/architecture/intelligence-layer.md`).

## 3. Supply-Chain & Secrets

- API keys (for optional Phase 4 LLM providers) are read from environment/secret config and never logged or written into `EvidenceSnapshot` or reports.
- Dependencies are tracked in `Cargo.lock` and audited via `cargo-audit` in CI.
