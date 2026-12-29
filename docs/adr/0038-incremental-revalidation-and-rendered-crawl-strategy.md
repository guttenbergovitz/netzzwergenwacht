# 0038. Versioned Incremental Revalidation and Rendered Crawl Strategy

## Status

Accepted

## Context

HTTP `304 Not Modified` responses prove only that the server's representation validator (`ETag` / `Last-Modified`) matches a prior fetch; they do not return links, subresource references, graph inputs, or findings, nor do they guarantee that updated analysis rule sets or rendered SPA behaviour remain unchanged. Similarly, post-crawl browser sampling (`sample_browser_on_crawl`) inspects only already-discovered pages and cannot feed client-side routes back into the crawl frontier.

## Decision

1. Persist versioned `CachedPageEvidence` (`CACHE_RULES_VERSION`) alongside HTTP validators in Turso (`SCHEMA_VERSION = 7`), clearing `cached_page_json` whenever a validator is updated without a snapshot (never pairing stale evidence via `COALESCE`). Reject cached entries whose `rules_version` (or collector/config fingerprint) mismatches the running binary.
2. Rehydrate `PageCrawlStatus::ReusedEvidence` with full prior `links`, `resources`, `external_links`, `graph_input`, `page_type`, and `report`, and account for reused pages explicitly in `CrawlCoverage::reused_evidence_urls` and `analysed_urls`.
3. Separate HTTP `304` freshness from browser/runtime freshness and extend `crawl` with an explicit `CrawlStrategy` (`http` | `adaptive` | `rendered`) so rendered DOM links and client-side routes can feed the discovery frontier deterministically within `ExecutionBudget`.

## Consequences

- Warm scans preserve the discovery surface, resource dependency graph, and diagnostic findings of cold scans while avoiding redundant full-body downloads.
- Rule upgrades cleanly invalidate prior cached reports instead of silently re-emitting outdated verdicts.
- Supporting `adaptive` and `rendered` frontier strategies adds bounded headless-browser cost during discovery, governed by `ExecutionBudget`.

## Status history

- Promoted from `Proposed` to `Accepted` on 2026-12-29: all three incremental revalidation points are implemented. `SCHEMA_VERSION` is `11` in `src/evidence_store.rs` (cited as 7 in this ADR's text), and forward-only migrations from earlier schema versions run through `MIGRATIONS` in `src/evidence_store/schema.rs`.
