# Competitive Capability Assessment: NetzZwergenWacht vs SiteOne Crawler & SquirrelScan

> **Scope**: Execution-path verification on `develop` against **SiteOne Crawler** (`crawler.siteone.io`, `janreges/siteone-crawler`) and **SquirrelScan** (`squirrelscan.com`, 350+ rules / 22 categories).
> **Rule**: Existence of a module or unit test is never treated as proof of end-to-end production equivalence.

## 1. Executive Summary

- **Verified NZW rule count**: `294` `const RULE_*` declarations across `src/analysis/` and `src/discovery/` (compared against SquirrelScan's 350+ rules).
- **Where NZW already leads**: evidence-first `Measurement<T>` / `CollectorOutcome<T>` contracts (no coerced zeros), Turso-backed versioned incremental crawling (`SCHEMA_VERSION = 7`, `CACHE_RULES_VERSION`, `config_fingerprint`, independent browser freshness), SSRF-hardened DNS pinning across HTTP/crawl/external-links, deterministic **Fix first** remediation ranking, SARIF/JUnit/GitHub/LLM/MCP outputs, and read-only Chromium behavioural/a11y/LoAF diagnostics.
- **Where SiteOne Crawler still leads**: pure-Rust negotiated TLS cipher/protocol diagnostics without external tools, passive technology stack fingerprinting (CMS/CDN/WAF/frameworks), explicit throughput throttling (`--max-reqs-per-sec`), authenticated crawl support (`--http-auth`), and large-scale operational validation.
- **Where SquirrelScan still leads**: total rule breadth (`350+` vs `294`), deep secret scanning (`90+` token patterns across `__NEXT_DATA__`, HTML comments, `.map`), and benchmarked cold/warm multi-framework validation.

## 2. SiteOne Crawler Execution-Path Matrix (`netzzwergenwacht-qkt`)

| Capability | SiteOne Crawler | NZW Execution Path Status | Gap / Action |
|---|---|---|---|
| Frictionless `scan <url>` | Single command runs all 16 analysers | **Implemented** (`nzw scan <url>` enables cache + `--auto-instruments` + `Adaptive` strategy by default) | Extract shared orchestration out of `src/main.rs` (`netzzwergenwacht-luk`) |
| Canonical `apex <-> www` & redirect loops | Handled in frontier | **Implemented** (`is_canonical_origin_alias` + `graph.rs` chain/loop rules) | Verified in unit tests; needs live fixture benchmark (`netzzwergenwacht-31j`) |
| Rendered / SPA crawling | Chromium mode feeds discovery | **Implemented (unit-tested)** (`CrawlStrategy::Http \| Adaptive \| Rendered` in `crawl.rs`) | Needs live SPA fixture validation (`netzzwergenwacht-q6s`) |
| Deep resource discovery | CSS, JS, images, fonts, srcset, manifest | **Implemented** (`srcset`, `manifest`, CSS `@import`, `@font-face` + edge propagation) | Add JS ES module `import` discovery & image dimension parsing (`netzzwergenwacht-4dr`) |
| Resource intelligence | Size, MIME, caching, compression, duplicates | **Partial** (64 KiB JS/CSS text signals, FNV-1a duplicates, 32 B magic-byte sniff, `.map` reachability probe) | Add PNG/JPEG/WebP/GIF header dimension parsing & structural CSS checks (`netzzwergenwacht-4dr`) |
| Native TLS & network diagnostics | Pure-Rust TLS version, cipher, chain, expiry | **Partial** (`TlsEvidence` captures cert/SAN/expiry; cipher/TLS version relies on optional `testssl.sh`) | Extract negotiated TLS version/cipher + DNS timing natively (`netzzwergenwacht-ffe`) |
| Technology stack detection | Passive CMS/CDN/WAF/framework detection | **Absent** (only `Server`/`X-Powered-By` header disclosure check) | Add passive technology stack detector (`bd` task to add) |
| Throughput & auth controls | `--max-reqs-per-sec`, `--http-auth`, `--proxy` | **Partial** (`max_concurrency` + 429/503 backoff; no RPS cap or HTTP Basic auth) | Track as operational enhancement |
| Actionable "Fix first" report | Prioritised "Fix first" table in HTML/CLI | **Partial** (`QualityAssessment::fix_first` computed in `assessment.rs`) | Surface in HTML, Markdown, and CLI text reports (`netzzwergenwacht-l5u`) |
| CI/CD & exports | JUnit, GitHub annotations, HTML, JSON, SARIF, `sitemap.xml` | **Implemented** (`report_ci.rs`, `report_html.rs`, `report_sarif.rs`, `report_llm.rs`) | Wire coverage-aware release gates & waivers (`netzzwergenwacht-aj7`) |
| Offline cloner / GIFs / 0–10 score | Included in SiteOne | **Explicit Non-Goal** (per OZF §5) | Intentionally omitted |

## 3. SquirrelScan Execution-Path Matrix (`netzzwergenwacht-4os`)

| Capability | SquirrelScan | NZW Execution Path Status | Gap / Action |
|---|---|---|---|
| Rule catalog breadth | 350+ rules / 22 categories | **Partial** (`294` `const RULE_*` declarations) | Reconcile missing rules by severity & utility (`netzzwergenwacht-q6s`) |
| Secret & leak detection | 90+ patterns (AWS/OpenAI/Stripe/`__NEXT_DATA__`/comments) | **Partial** (`sec.dom.exposed_secrets` covers basic patterns) | Expand token patterns & `__NEXT_DATA__`/comment scanning (`netzzwergenwacht-q6s`) |
| Agent formats & MCP | `--format llm`, `llms.txt`, coding-agent loop | **Implemented** (`--format llm`, `nzw mcp` stdio server, `fix` prompts) | Consolidate evidence lifecycle across `scan`/`check`/`patrol`/`investigate` (`netzzwergenwacht-lp6`) |
| JSON-LD entity mapping | `squirrel entities` cross-page entity graph | **Implemented** (`schema.rs` + `graph.rs` entity consistency) | Validate against multi-page fixtures (`netzzwergenwacht-31j`) |
| Incremental & large-scale efficiency | Fast warm scans, bounded memory | **Partial** (Turso v7 + `config_fingerprint` + `ReusedEvidence` rehydration) | Disk-backed frontier, streaming persistence, interrupted recovery (`netzzwergenwacht-8wv`) |
| Strict deadline governance | Bounded per-run execution | **Partial** (`remaining_audit_budget` per phase) | Enforce strict `timeout_at` ceiling across all phases (`netzzwergenwacht-49h`) |

## 4. Dioxus Entry Gate Verdict

**BLOCKED** until all P0 `bd` Completion Gate issues (`luk`, `49h`, `8wv`, `4dr`, `q6s`, `lp6`, `31j`, plus technology stack detection) are implemented and empirically validated.
