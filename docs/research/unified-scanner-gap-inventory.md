# Unified Scanner Gap Inventory (SquirrelScan & SiteOne Crawler)

This document consolidates verified diagnostic and crawler gaps from **both** reference tools against **NetzZwergenWacht** (`develop`, **280** `RULE_*` constants in `src/analysis/`).

- **SquirrelScan** baseline: pinned commit `a536c5282220784343c9cb3213b8f29d16f8b47b` (`364` statically declared native rules in `squirrelscan-rule-inventory.json`, `395` documented).
- **SiteOne Crawler** baseline: `crawler.siteone.io` public documentation (modular analyzers across SEO/OpenGraph, Security/Cookies/TLS, Accessibility, Performance, Best Practices, Broken Links/Redirects, and CI/CD exports).
- **Exclusions**: Cloud-only reputation feeds (`integrity/*`), CrUX/RUM field telemetry, keyword-volume gaps (`gaps/*`), legal/E-E-A-T authority judgements, and SiteOne's offline website cloner/mirror are intentionally out of scope per ADR `0016`–`0019` and `0033`–`0035`.

---

## 1. Prioritised Gap Register (Both Tools)

| Priority | Gap / Scanner | Source Tool | Domain | External Weight / Severity | NZW Status | `bd` Issue |
| --- | --- | --- | --- | --- | --- | --- |
| **P1** | Canonical host redirect handling (`apex <-> www`) in crawl frontier | Both | `crawl` | Critical crawl blocker | **Closed** (`discovery/mod.rs`, `robots.rs`, `crawl.rs`) | `netzzwergenwacht-00o` |
| **P2** | Pure-HTTP ARIA & HTML accessibility rules (`aria-hidden-body`, `aria-roles`, `aria-valid-attr`, `aria-valid-attr-value`, `button-name`, parent/child roles, `label-in-name`) | SquirrelScan (+ SiteOne WCAG) | `a11y` | `error`, `w=8..10` | **Closed** (`aria.rs`, `a11y.interactive.label_in_name`) | `netzzwergenwacht-2mx` |
| **P2** | JSON-LD entity identity & validation profiles (`entity-identity`, `entity-split-identity`, `entity-dangling`, `product`, `local-business`, `article`) | SquirrelScan | `schema` | `error`/`warning`, `w=5..6` | **Closed** (`schema.rs`, `graph.schema.entity_conflicts`) | `netzzwergenwacht-o3w` |
| **P2** | `hreflang` reciprocity & target validity (`hreflang-targets`, locale mixing) | SquirrelScan | `i18n` | `warning`, `w=3..5` | **Closed** (`graph.i18n.hreflang_targets`, `graph.i18n.hreflang_reciprocity`) | `netzzwergenwacht-o3w` |
| **P2** | URL hygiene & social consistency (`url/session-ids`, `hyphens`, `lowercase`, `special-chars`, `social/og-url-match`, `og-image-size`) | SquirrelScan (+ SiteOne OG) | `url` / `social` | `warning`, `w=3..5` | **Closed** (`such.url.hygiene`, `such.social.og_url_mismatch`) | `netzzwergenwacht-o3w` |
| **P2** | External coding-agent integration: MCP server & compact `--format llm` over the 21 offline Evidence Query tools | SquirrelScan | `integration` | Core IDE fix-loop feature | **Closed** (`mcp.rs`, ADR `0036`, 6 `EvidenceStore` query tools) | `netzzwergenwacht-3ca` |
| **P3** | Inline SVG hygiene (oversized `>5 KB`, invalid/unclosed tags, duplicate inline SVGs across pages) | SiteOne | `best-practices` | Core SiteOne Best-Practices check | **Closed** (`vis.images.inline_svg_hygiene`) | `netzzwergenwacht-j6k` |
| **P3** | Excessive DOM nesting depth (`> 30` levels) | SiteOne | `best-practices` | Core SiteOne Best-Practices check | **Closed** (`perf.dom.nesting_depth`) | `netzzwergenwacht-j6k` |
| **P3** | Non-clickable phone numbers (plain-text numbers missing `tel:` links) | SiteOne | `mobile` / `best-practices` | Core SiteOne Best-Practices check | **Closed** (`inh.content.unlinked_phone_numbers`) | `netzzwergenwacht-j6k` |
| **P3** | HTTP/2 & HTTP/3 transport protocol adoption check | SiteOne | `network` / `perf` | Core SiteOne protocol check | **Closed** (`netz.http.http3_alt_svc`) | `netzzwergenwacht-j6k` |
| **P3** | Core & mobile HTML hygiene (`core/canonical-header`, `mobile/viewport-zoom`, `mobile/web-app-manifest`) | SquirrelScan | `core` / `mobile` | `error`/`warning`, `w=3..7` | **Closed** (`such.canonical.header_mismatch`, `vis.mobile.viewport_zoom_locked`) | `netzzwergenwacht-0yl` |
| **P3** | Agent Experience (`ax`) surfaces (`AGENTS.md`, `/.well-known/*`, `Content-Signal` directives, token-weight ratio) | SquirrelScan | `ax` | `error`/`warning`, `w=2..3` | **Closed** (`inh.ax.token_weight`, `site.origin.llms_txt`) | `netzzwergenwacht-0yl` |
| **P3** | CI/CD & utility exports: JUnit XML, GitHub Actions annotations, `sitemap.xml`, Markdown/`llms.txt` export | SiteOne | `reporting` | Core SiteOne CI/export feature | **Closed** (`report_ci.rs`, `--format junit|github|sitemap|llms`) | `netzzwergenwacht-uki` |
| **P3** | Conditional re-crawl caching (`ETag`/`If-Modified-Since`) & depth presets (`quick`/`surface`/`full`) | SquirrelScan | `discovery` | Re-crawl efficiency & UX | **Closed** (`EvidenceStore` v6 `page_validators`, `--reuse-cache`, `--level`) | `netzzwergenwacht-yvt` |

---

## 2. SiteOne Crawler Analyser Coverage Matrix

| SiteOne Analyser Module | What SiteOne Checks | NZW Status |
| --- | --- | --- |
| **SEO & OpenGraph** | Titles, meta descriptions, H1 presence/duplicates, uniqueness across pages, `noindex`, OG tags | **Covered** (`seo.rs`, `graph.rs`) |
| **Security & Headers** | CSP, HSTS, XFO, XCTO, cookie flags (`Secure`, `HttpOnly`, `SameSite`), mixed content, SSL/TLS | **Covered** (`security.rs`, `network.rs`) |
| **Accessibility (WCAG)** | `alt`, `aria-*`, semantic landmarks, `lang`, heading hierarchy (`h1`–`h6` skipped levels), label-in-name | **Covered** (`accessibility.rs`, `aria.rs`, `semantics.rs`) |
| **Performance & Speed** | Response times, slow URLs, status codes, Gzip/Brotli compression, WebP/AVIF formats, INP | **Covered** (`performance.rs`, `network.rs`, `visual.rs`) |
| **Broken Links & Redirects** | Broken internal/external links with source-page attribution, 301/302 redirect chains/loops | **Covered** (`graph.rs`, `network.rs`, `external_links.rs`) |
| **Best Practices & Protocol** | Oversized/duplicate inline SVGs, DOM depth `>30`, `tel:` links, HTTP/3 `Alt-Svc` | **Covered** (`visual.rs`, `performance.rs`, `content.rs`, `network.rs`) |
| **Exports & CI/CD** | Single-file HTML, JSON, SARIF, `JUnit` XML, GitHub annotations, `sitemap.xml`, `llms.txt` / Markdown, `--format llm` | **Covered** (`report_html.rs`, `report_sarif.rs`, `report_ci.rs`, `report_llm.rs`) |
