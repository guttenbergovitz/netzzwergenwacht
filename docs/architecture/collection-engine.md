# Collection Engine

> **Status**: Target Design (Phase 1 HTTP collector; Phase 2 browser & external adapters).

The **Collection Engine** is solely responsible for acquiring external evidence once per audit target and producing an immutable `EvidenceSnapshot`.

## 1. Responsibilities

- **HTTP & Redirect Collection** (`reqwest` + `rustls`):
  - Capture status code, redirect chain (up to `max_redirects`), response headers, response body (bounded by `max_response_bytes`), and timing metadata.
- **TLS & DNS Observations**:
  - Record negotiated TLS version, cipher suite, certificate subject/issuer/SANs/expiry from `rustls` handshake, and resolved IP addresses.
- **Browser Session Collection** (Phase 2):
  - Single controlled headless Chromium session per viewport profile (or isolated sessions only where measurement methodology requires it, e.g., clean cache for Lighthouse).
  - Attach console error and network failure listeners **before** navigation.
  - Capture rendered DOM, console events, failed network requests, and bounded screenshots.
- **External Tool Adapters** (Phase 2):
  - **Lighthouse** adapter for Core Web Vitals and performance traces.
  - **axe-core** adapter for rendered-DOM accessibility checks.
  - Optional active security adapters (only when explicitly authorised).

## 2. Failure & Isolation Semantics

- Each collector returns `CollectorOutcome<T>`: `Captured { data }` | `Partial { data, warnings }` | `Failed { error }` | `Unavailable { reason }` | `Skipped { reason }` (`CollectorState` summarises these as `captured`, `partial`, `failed`, `unavailable`, `skipped`).
- `Unavailable` marks a missing or unsupported instrument binary or runtime capability (for example `axe`, `lighthouse`, `node`/Chromium, `vnu` or `testssl.sh` not installed, or a non-HTTPS target for `testssl.sh`); `Skipped` is reserved for policy, operator opt-out or execution-budget skips; `Failed` is reserved for collection attempts that started and failed.
- In domain assessment an unavailable collector or `CheckStatus::Unavailable` is a coverage gap (`InsufficientEvidence` or `NotEvaluated`), never an `ExecutionError` and never compatible with `DomainVerdict::Pass`. Domain `Pass` additionally requires at least one passed check, no unavailable checks in the domain and no failed collector source for that domain; policy-skipped checks remain visible in `checks_unavailable` and report limitations.
- Collector failures do not crash the orchestrator; they are recorded in the `EvidenceSnapshot` so downstream analysers know which evidence is absent. A policy evaluation deserialised from legacy JSON without `outcome` derives it from `passed` (never defaulting to `pass`).

## 2a. Application crawl scheduling

Application-wide acquisition is scheduled, not looped (ADR 0027). `crawl_and_cluster` consumes a
deduplicating priority frontier through a bounded worker pool:

- The global worker count comes from `ExecutionBudget::max_concurrency`; each host is additionally
  capped at four concurrent acquisitions, so one origin cannot occupy the pool.
- The frontier has a fixed byte-free capacity (`max_pages * 4`, clamped to 32..=4096). Rejected
  offers are counted as `queue_rejections`; repeat offers are counted as `duplicate_offers`.
  Neither is silently discarded.
- `/robots.txt` is retrieved once per crawl before any page is fetched and evaluated for this
  agent's token, including `*` wildcards and `$` anchors. Disallowed URLs are discovered but never
  requested, and are reported separately from budget skips. A `robots.txt` that cannot be
  retrieved is reported as `unavailable`, never as "everything is allowed".
- One pooled HTTP client is reused per host and pinned address set for the duration of the crawl.
  Reuse cannot weaken SSRF defence: the cached client can only reach addresses validated when it
  was created, and a new resolution yields a different cache key.
- `CrawlCoverage` partitions the discovered population into fetched, analysed, failed, budget
  skipped, robots blocked and cancelled, and reports `complete = false` whenever any URL was left
  unacquired. Counts are observed, never estimated.

## 2b. Shared resource acquisition

A crawl treats scripts, stylesheets and images as diagnostic objects rather than page decoration.
After the page population is known, the crawl deduplicates every same-origin subresource reference
and acquires each distinct URL once, bounded by the crawl deadline, the global worker limit and a
per-crawl resource bound (`max_pages * 8`, clamped to `32..=1024`).

What the acquisition records is what the response showed: status, declared `Content-Type` and
`Content-Encoding`, declared `Cache-Control`, presence of `ETag` and `Last-Modified`, and the bytes
read. Bodies are streamed, counted and discarded. `truncated` marks a read that stopped at the byte
cap, so a truncated size is a lower bound rather than the resource's size.

Cross-origin references are discovered and counted in `ResourceCoverage::external_refused`, never
fetched: a link to a CDN is evidence that a dependency exists, not authorisation to contact it.

`ResourceCoverage` reports discovered, fetched, failed, skipped and cancelled resources separately
from page coverage, because a page bound and a resource bound are different limitations and must not
be reported as one number. Resource observations are sorted by URL so the report is stable regardless
of completion order.

## Source content segmentation

The shared HTML5 parse yields content evidence for editorial integrity and
internationalisation checks. Paragraph references are zero-based positions in
body-subtree element order for the captured HTML. Consumers can resolve them
within that document. Changes to the document can shift those positions.

The collector records paragraph text with Unicode whitespace collapsed and
retains local and inherited language declarations within explicit limits.
Language checks exclude nested declarations from whole-paragraph inference.
The collector excludes explicitly hidden HTML and non-content elements.
Computed CSS visibility, rendered clipping and client-generated content require
browser evidence.

For a unique main landmark, the collector counts eligible source words inside
and outside it. The existing boilerplate rule uses a majority outside-main
threshold as a structural heuristic. Cross-page repetition and template
membership require separate observations. Empty regions are defined narrowly
as eligible regions without child elements or non-whitespace text.

The snapshot query exposes pages of 16 paragraph references and word counts,
along with retention status and the main-landmark distribution. Specialist and
Kommandant prompts receive the first page for complete HTML up to 512 KiB.
The prompt projection contains numeric metadata and no page text or collector
error messages. The query derives its evidence from the captured HTML locally.

## Browser runtime and network timeline

The existing Chromium session records network and classified runtime events
in collector receive order. Optional protocol timestamps preserve their
monotonic or Unix clock domain. A request ID and redirect hop identify observed
stages within the session. Frame and loader identifiers appear when CDP
provides them.

HTTP responses, transport failures, cancellations and browser or collector
blocks have separate event types. A known collector policy block suppresses
the corresponding terminal failure event. When CDP omits the network ID,
the block remains an uncorrelated observation. Response statuses come from
CDP response events. Wire-level cache revalidation status from additional
protocol events is unavailable in this slice.

The timeline retains up to 512 events and records truncation and the
observation end. URL evidence is limited to HTTP(S) origins. The timeline
omits request paths, credentials, queries, response bodies and raw runtime
messages. Existing browser summaries retain their own evidence contracts.

The Rust query pages through captured snapshot events in groups of 16.
Kommandant can request the first page without starting a browser. The
evaluation accepts timeline citations only when their sequence numbers appear
on that page. The sequence records observation order and can support further
investigation of a correlation.

## Rendered DOM segmentation

A read-only probe in an isolated Chromium execution world measures paragraphs
and semantic regions in the main document at the existing desktop viewport.
The snapshot records viewport dimensions and capture-local node positions.
These positions resolve only within a single capture. Comparing a source
document and a browser snapshot can show differing observations, while tracking
the cause or matching elements across captures requires further evidence.

Computed CSS checks cover display, visibility, opacity and content visibility.
The probe retains bounded excerpts from eligible text nodes, collapses
whitespace, and inserts separators at structural boundaries. Nested regions may
include the same text as their paragraphs. Editable content, form controls and
CSS-masked text are excluded. Frames, shadow trees, pseudo-elements, geometry,
clipping and occlusion are outside coverage.

The traversal stops at 16,384 node visits and skips subtrees below depth 64.
It retains 256 blocks, normalises at most 2,048 UTF-16 units per text run,
and retains at most 512 per block. Limit flags identify partial evidence.
A failed probe leaves segmentation unavailable. The serialised snapshot can
contain visible page text. Investigation prompts query bounded block metadata
(capture-local node ID, kind, CSS visibility, word/character counts, structural
identity, and SHA-256 text fingerprint) via `investigation::evidence_query`
without exposing raw rendered text excerpts.

### Matching rendered elements between captures

The renderer records tag ancestry without sibling positions. A separate
bounded walk of up to 16,384 main-document light DOM nodes counts non-empty IDs
of at most 128 UTF-16 units. The adapter stores a SHA-256 digest of the UTF-16LE
ID instead of its literal value. The digest is a comparison key and can still
reveal low-entropy IDs by guessing.

The deterministic matcher requires the same final URL and viewport and complete
structural coverage in both captures. The browser adapter discards segmentation
if the URL changes between the session URL observation and the DOM probe.
The matcher first uses a shared ID observed as
unique in both documents. For blocks without IDs it requires a unique matching
kind and tag path in both captures. Duplicates and repeated structures stay
ambiguous. The matcher does not use text, so a text edit can preserve a match.
These observations associate rendered blocks. Reused IDs and structurally
equivalent replacements can still refer to different source components.

The Rust API `analysis::element_identity::match_rendered_blocks` reads existing
browser evidence. Older snapshots still load and report identity as unavailable.
An unmatched key means the current capture supplies no comparable candidate.

### Comparing rendered text on matched blocks

The browser adapter fingerprints complete observed text on CSS-visible blocks.
Version 1 hashes the collector's whitespace-normalised excerpt in Unicode NFC
using SHA-256 over UTF-8. Case is preserved. The digest describes only the
collector's existing main-document text scope and can expose low-entropy text
by guessing.

`analysis::content_fingerprint::compare_rendered_block_text` uses the existing
element matcher to compare two captured documents with the same final URL
and viewport and complete structural identity coverage. It reports changed,
unchanged or not comparable for baseline blocks. An ambiguous or missing match,
hidden block, truncated text, absent fingerprint or unsupported fingerprint
version leaves the comparison unavailable for that block. Older captures still
load without fingerprints. The API uses captured observations and performs no
acquisition.

### Comparing saved audits

Audit JSON and JSONL history optionally retain the rendered comparison
projection. It contains capture-local block positions, identity observations,
text fingerprints and coverage, with a SHA-256 key for the exact final browser
URL. The projection omits rendered excerpts and the raw browser URL. Existing
HTTP evidence retains its own fields.

`nzw diff` reads saved reports and uses the rendered projection when both
audits have comparable evidence. The text output gives counts and reasons for
incomparable blocks. JSON also includes each baseline block's result. Reports
saved before this feature still load and give an explicit unavailable result.
Rendered text changes are observations and preserve the existing finding-based
exit codes.

### Operation Aufrüstung IV Sensory Inventories & Offline Evidence Query Engine

During a Chromium collection session (`src/adapters/browser.rs` + `src/adapters/sensory_collectors.js`), the CDP harness captures bounded, secret-safe sensory inventories alongside the network timeline and rendered DOM blocks:

- **Wave IV-A2 (Timeline Sensory & Failed Dependencies)**: Redacted `endpoint_path` (pathname only, stripping credentials, query strings, and fragments), `TimelineCacheSource` (`Network`, `DiskCache`, `ServiceWorker`, `PrefetchCache`, `Revalidated304`), and `TimelinePhaseTimings` (`dns_ms`, `connect_ms`, `tls_ms`, `send_ms`, `ttfb_ms`).
- **Wave IV-B (Functional Intelligence)**: `InteractiveElementInventory` (`src/domain/functional_intelligence.rs`) with stable element identity, SHA-256 accessible-name fingerprints, bounding geometry, safety classification (`ReadOnlyNavigation`, `ReadOnlyUiToggle`, `FormInput`, `StateChangingSubmission`), and functional classification (`Cta`, `NavigationMenu`, `Search`, `Dialog`, `Tabs`, `Accordion`, etc.); `ApplicationStateSnapshot`; and `UserJourneyTrace` (bounded restricted behavioural probes on native disclosures, each step recording a 250 ms observation window, its termination reason, and whether local state restoration succeeded).
- **Wave IV-C (Presentation & Accessibility Intelligence)**: `VisualGeometryInventory` (`src/domain/presentation_accessibility.rs`) capturing element-level overflow, clipping, center-point occlusion, and stacking contexts; `AccessibilityNodeInventory` from `Accessibility.getFullAXTree` with SHA-256 accessible-name fingerprints; modal Escape/focus restoration probes; and `axe-core` `target_selectors`.
- **Wave IV-D (Security, Privacy & Third-Party Surfaces)**: `CookieAndStorageInventory` (`src/domain/security_privacy.rs`) recording cookie security flags (`Secure`, `HttpOnly`, `SameSite`, `__Host-`/`__Secure-` prefix validity) and web storage key names + byte lengths (omitting raw cookie/storage values); `ThirdPartyInventory`; `SecurityPostureSummary`; and `SecurityChallengeEvidence`.
- **Wave IV-E (Performance Attribution, Media & Fonts)**: `PerformanceAttributionEvidence` (`src/domain/performance_rendering.rs`) attributing a labelled LCP candidate, the largest CLS session window, gated Long Task totals, hydration framework signatures, and classified render-blocking head resources (confirmed, potential, unknown); and `MediaAndFontInventory`. Observer installation flags gate every value: an unobserved metric is absent, never zero.
- **Wave IV-F (Search, Indexability & Structured Data)**: `IndexabilityAuthorityEvidence` (`src/domain/seo_structured_data.rs`) comparing HTTP, source HTML, and rendered DOM canonicals, robots directives, hreflang Matrix, and `html[lang]`; and `StructuredDataInventory` (JSON-LD, Microdata, OpenGraph, Twitter Card summaries).
- **Wave IV-G (Cross-Context Parity, Responsive Layout & Link Graph)**: Source-vs-rendered landmark comparison (`compare_source_and_rendered`), `ResponsiveComparisonEvidence` (`src/domain/cross_context_graph.rs`) across desktop (`1280x800`) and mobile (`390x844`) viewports, and `LinkGraphInventory`.
- **Wave IV-H & IV-I (Visual Artefacts, Service Worker Lifecycle, TLS/CAA & Patrol Catalog)**: `VisualArtefactEvidence` (SHA-256 viewport screenshot digest and `above_fold_retained_element_coverage_milli`, a geometric estimate over retained element rectangles rather than pixel coverage), `ServiceWorkerLifecycleEvidence`, `TlsAndCaaDiagnostics` (leaf-certificate projection plus direct CAA records, collected only when a DNS resolver endpoint is configured in `src/config.rs`), and indexed `PatrolIndexCatalog` (`src/patrol/memory.rs`).

All 23 offline query operations in `src/investigation/evidence_query.rs` and `src/investigation/browser_timeline.rs` operate strictly over `&EvidenceSnapshot` with explicit `EvidenceQueryStatus`; numeric filters exclude unobserved values rather than treating them as zero, and no query exposes raw rendered text, cookie values, or storage values. Every query supports bounded 16-item pagination, validates citations in `KommandantZwerg`, and is explorable across 19 categories in the `Zwergenleitstand` TUI (`nzw tui`).

The crawl also records a page-to-resource edge for every reference it observed, sorted by page and
then resource. The edge is emitted even when the resource was never acquired, because the page's
dependence is a separate fact from the acquisition outcome; only pages whose document was fully
captured contribute edges, since a truncated document yields an incomplete reference list.
