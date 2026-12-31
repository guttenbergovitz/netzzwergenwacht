# Fixture benchmark: detection and resource cost

Date: 2026-12-01. Delivers bead `netzzwergenwacht-31j`. The harness replaces the earlier
single-fixture smoke script.

## Method

`scripts/benchmark/run.py` (Python standard library only) serves nine controlled fixture sites
from a local server and runs every tool several times per scenario, each time in a fresh,
isolated cache directory. Run it with `task bench:fixtures` (or `REPS=10 task bench:fixtures`).

- **Fixtures and ground truth.** `scripts/benchmark/scenarios.json` defines each site page by
  page. Pages are clean unless a flag seeds a defect, and `truth` lists exactly the seeded
  defects. "Clean" means clean by every tool's own thresholds: titles are 30 to 60 characters,
  descriptions 120 to 160, every page has `lang`, an H1 and image alternative text, and the 404
  page is a well-formed page.
- **Scoring.** `scripts/benchmark/classes.json` maps nine tool-neutral defect classes to the rules
  each tool reports them with. The mapping is a human judgement checked against each tool's
  output on these fixtures. It does not claim the rules are equivalent in general. SquirrelScan
  entries name the individual check (`rule#check`), so a "title too short" warning is not read
  as a missing title. A finding of a mapped rule counts as TP if seeded and FP otherwise; a
  seeded defect without one counts as FN. Unmapped classes are not scored for that tool.
- **Resource metrics.** Each run executes in its own measuring interpreter, which records wall
  time, user and system CPU time and peak RSS. Peak RSS is that of the largest single process of
  the run (for a rendered nzw scan, usually the browser), not a sum. The fixture server counts
  requests, conditional requests, `304` responses and body bytes.
- **Honesty rules.** A run that times out (180 s), produces no parsable output, or whose output
  fails the schema check is a failed run, never a result. The schema check requires the fields the
  scorer reads and at least one analysed page; for SquirrelScan it also requires the report schema
  version pinned in `tools.json` (1.30). A tool that is missing or differs from the version pinned in
  `scripts/benchmark/tools.json` is reported as unverified. A scenario a tool cannot run as
  specified is reported as unverified for that tool, not as zero findings. Each scenario records
  whether the score was identical across repetitions.
- **Raw artefacts.** Every run's command, metrics, stdout, stderr and output file are kept under
  `target/benchmark/<timestamp>/raw/`, next to `results.json` and `summary.md`.
- **Self-check.** `python3 scripts/benchmark/run.py --self-test` fails if scoring stops
  separating TP, FP and FN.

## Scenarios

| Scenario | Seeded defects |
| --- | --- |
| `clean` | none (false-positive control) |
| `seo_metadata` | missing title, missing meta description, missing H1, each on its own page |
| `accessibility` | image without alternative text, document without `lang` |
| `broken_links` | internal link to a `404` page |
| `exposed_secret` | live-looking API key in markup |
| `redirect_chain` | internal link through two `301` redirects |
| `duplicate_titles` | two pages sharing a title |
| `spa_rendered_link` | missing H1 on a page reachable only through a script-inserted link |
| `warm_revalidation` | the `seo_metadata` site scanned twice with the cache kept |

## Results

macOS 27.0.1 on arm64 with 8 CPUs, 5 repetitions per scenario. nzw `0.2.0-alpha.1` built from
the checkout (release), crawling `--strategy http` (`rendered` for the SPA scenario). SquirrelScan
`0.0.191`, run `--offline --http --no-publish`. Both with at most 20 pages and depth 3. Every run
succeeded and every score was identical across repetitions.

| Tool | TP | FP | FN | Precision | Recall | Scenarios scored |
| --- | --- | --- | --- | --- | --- | --- |
| nzw | 13 | 0 | 0 | 1.00 | 1.00 | 9 of 9 |
| SquirrelScan | 12 | 0 | 0 | 1.00 | 1.00 | 8 of 9 (SPA unverified: its rendering runs only in its cloud service) |

| Tool | Cold wall time, median | Cold CPU time | Peak RSS | Requests per cold scan |
| --- | --- | --- | --- | --- |
| nzw, HTTP scenarios | 0.05 to 0.09 s | 0.03 to 0.04 s | 26 MiB | 11 to 13 |
| nzw, rendered SPA | 3.9 s | 2.7 s | 201 MiB | 16 |
| SquirrelScan | 0.71 to 1.17 s | 0.93 to 1.37 s | 182 to 203 MiB | 31 to 37 |

Warm revalidation: nzw received three `304` responses (one per child page) and made 13 requests
in both runs. SquirrelScan received five `304` responses, made 36 requests, and its warm run was
faster than its cold run (0.56 s against 0.76 s).

## What these results do and do not show

- Both tools detect every seeded defect in the scenarios they ran, without false positives. The
  fixtures are therefore too easy to separate the tools on detection; harder fixtures (near
  thresholds, mixed signals, larger sites) are needed before any accuracy comparison.
- The workloads differ. SquirrelScan evaluates about 259 rules and probes more paths on the
  audited site (31 to 37 requests against nzw's 11 to 13). The time and memory figures measure
  each tool doing its own job on these sites. They are not a like-for-like speed comparison and
  must not be quoted as one.
- These are tiny loopback sites on one machine. They say nothing about behaviour on real
  applications, at scale, or over a network.
- SiteOne Crawler, named in earlier research, was not installed; the harness reports it as unverified rather than omitting it.

## Findings that changed the product

- `nzw scan --no-auto-instruments --strategy rendered` silently crawled HTTP-only, so the SPA
  scenario first scored a false negative. An explicit `--strategy` now always applies.
- With a minimal 404 page, nzw reported a missing title, description and `lang` on the error
  response itself. Decided in `netzzwergenwacht-lxf`: `SuchZwerg` skips non-indexable SEO metadata
  (`such.meta.title`, `such.meta.description`, `such.meta.canonical`, `such.meta.canonical_absolute`,
  `such.social.metadata`, `such.social.missing_preview_image`) on HTTP `>= 400` responses with an
  explicit `Skipped` status, while `ZugänglichkeitsZwerg` keeps checking user-facing `<title>` and
  `lang` (`a11y.doc.title_presence`, `a11y.doc.lang`). Verified by the `minimal_error_page`
  scenario.
- The first harness counted only failed SquirrelScan checks and missed its warnings, which
  understated its recall. Warnings now count, mapped per check.

## Harder fixture extension (2026-12-30, partial `netzzwergenwacht-b9p`)

Added four harder scenarios to `scripts/benchmark/scenarios.json` (`scripts/benchmark/run.py` now
supports `generate_pages`, per-scenario `max_pages`, `canonical_to`, `noindex`, `gzip_css` > 64 KiB
and `gzip_js`):

- `near_threshold`: titles of 9, 29 and 30 characters (exposing threshold differences: nzw flags
  only the 9-char title below its 10–60 range; stricter tools flag 29 vs 30).
- `canonical_conflict`: cross-page canonical loop (`/a -> /b -> /a`) plus `noindex` + canonical
  conflict on `/c`.
- `compressed_assets`: valid gzip-compressed CSS (> 64 KiB) and gzip-compressed JS module
  (false-positive guard for truncated compressed subresources).
- `large_50_pages`: 52-page mixed-signal site (depth 1–3, `max_pages: 60`) with 3 seeded defects
  among 49 clean pages.

Measured on `nzw 0.5.0-alpha.1` (`dad19e9`, macOS 27.0.1 arm64, 1 rep, `--tools nzw`):

| Scenario | Status | TP | FP | FN | Cold wall | RSS | Requests |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `near_threshold` | ok | 1 | 0 | 0 | 0.07 s | 28.1 MiB | 13 |
| `canonical_conflict` | ok | 2 | 0 | 0 | 0.04 s | 28.2 MiB | 13 |
| `compressed_assets` | ok | 0 | 0 | 0 | 0.04 s | 27.7 MiB | 12 |
| `large_50_pages` | ok | 3 | 0 | 0 | 0.07 s | 38.8 MiB | 61 |

Competitor tools (SquirrelScan rules for the new classes, SiteOne Crawler adapter) were not run in
this slice; `netzzwergenwacht-b9p` stays open until cross-tool runs are recorded.

### Catch-all `soft_404` extension and crawl baseline fix (2026-12-30, partial `netzzwergenwacht-b9p`)

Added the `soft_404` scenario (`catch_all_soft_404: true` in `scripts/benchmark/run.py`, mapping
`soft_404` → `netz.http.soft_error` in `scripts/benchmark/classes.json`). The initial run caught a
real product gap in `nzw scan`: `CrawlRun` collected `soft_404_baseline` only at the end in
`analyse_graph`, so per-page `analyse_for_crawl` never received it and scored `TP 0 / FP 0 / FN 1`
(13 requests, 0.07 s).

After probing `soft_404_baseline` once in `CrawlRun::prepare()`, threading it into `PageSchedule`,
and reusing it via `ProbeCollector::collect_origin_probes_with_baseline` (zero extra HTTP
requests), re-running `nzw 0.5.0-alpha.1` (1 rep, `--tools nzw`):

| Scenario | Status | TP | FP | FN | Cold wall | RSS | Requests |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `clean` | ok | 0 | 0 | 0 | 0.08 s | 27.3 MiB | 12 |
| `broken_links` | ok | 1 | 0 | 0 | 0.04 s | 27.3 MiB | 12 |
| `soft_404` | ok | 1 | 0 | 0 | 0.04 s | 27.4 MiB | 13 |

### Cross-tool run: `nzw 0.5.0-alpha.1` vs `SquirrelScan 0.0.191` (2026-12-30, `netzzwergenwacht-b9p`)

Fixed `Squirrel.command` in `scripts/benchmark/run.py` to pass `scenario.get("max_pages", 20)`
instead of a hardcoded `-m 20` (so `large_50_pages` crawls all 52 pages on both tools). Added two
verified SquirrelScan mappings to `scripts/benchmark/classes.json`:

- `suboptimal_title_length` → `core/meta-title#meta-title-too-short`
- `soft_404` → `crawl/soft-404#soft-404`

`canonical_loop` and `noindex_canonical_conflict` remain unmapped for SquirrelScan because
`SquirrelScan 0.0.191` did not emit a canonical-loop check or a `noindex`+canonical conflict check
on `canonical_conflict` (it emitted `core/canonical#canonical-to-homepage` and
`core/robots-meta#robots-meta` only).

Run: `python3 scripts/benchmark/run.py --tools nzw,squirrel,siteone --reps 3` (`75d8a0c`,
macOS 27.0.1 arm64, 8 CPUs, every score identical across all 3 repetitions):

| Tool | TP | FP | FN | Precision | Recall | F1 | Scenarios scored |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `nzw 0.5.0-alpha.1` | 23 | 2 | 0 | 0.92 | 1.00 | 0.96 | 15 of 15 |
| `SquirrelScan 0.0.191` | 18 | 1 | 2 | 0.95 | 0.90 | 0.92 | 14 of 15 (`spa_rendered_link` unverified: cloud rendering only) |
| `SiteOne Crawler` | — | — | — | — | — | — | unverified (binary not found on `PATH`) |

> **Denominator note:** Do not quote the headline F1 figures above head-to-head because they use
> different denominators (`nzw` scores 15 scenarios and 13 classes; `SquirrelScan` scores 14
> scenarios and the 11 classes with verified mappings — `spa_rendered_link`, `canonical_loop` and
> `noindex_canonical_conflict` are excluded for SquirrelScan). Over the **comparable subset** (14
> shared scenarios, 11 shared classes at `75d8a0c`):
>
> - `nzw 0.5.0-alpha.1`: TP `20` / FP `2` / FN `0` (precision `0.91`, recall `1.00`, F1 `0.95`; FP `2`
>   fixed by `netzzwergenwacht-1df` on `1aa89fe`, yielding `20/0/0` in those classes)
> - `SquirrelScan 0.0.191`: TP `18` / FP `1` / FN `2` (precision `0.95`, recall `0.90`, F1 `0.92`)

| Scenario | `nzw` (TP/FP/FN, wall, RSS, req) | `SquirrelScan` (TP/FP/FN, wall, RSS, req) |
| --- | --- | --- |
| `clean` | 0/0/0, 0.04 s, 27.7 MiB, 12 | 0/0/0, 0.46 s, 204.3 MiB, 39 |
| `seo_metadata` | 3/1/0, 0.04 s, 28.1 MiB, 13 | 3/0/0, 0.51 s, 198.2 MiB, 40 |
| `accessibility` | 2/0/0, 0.04 s, 27.8 MiB, 12 | 2/0/0, 0.51 s, 200.4 MiB, 38 |
| `broken_links` | 1/0/0, 0.04 s, 27.6 MiB, 12 | 1/0/0, 0.45 s, 197.1 MiB, 38 |
| `exposed_secret` | 1/0/0, 0.04 s, 27.4 MiB, 11 | 1/0/0, 0.45 s, 195.8 MiB, 36 |
| `redirect_chain` | 1/0/0, 0.04 s, 27.5 MiB, 13 | 1/0/0, 0.45 s, 199.5 MiB, 40 |
| `duplicate_titles` | 1/0/0, 0.04 s, 27.7 MiB, 12 | 1/0/0, 0.45 s, 199.2 MiB, 38 |
| `spa_rendered_link` | 1/0/0, 2.41 s, 204.9 MiB, 16 | unverified |
| `warm_revalidation` | 3/1/0, 0.04 s, 28.2 MiB, 13 (`304=3`) | 3/0/0, 0.46 s, 199.8 MiB, 39 (`304=5`) |
| `near_threshold` | 1/0/0, 0.04 s, 28.0 MiB, 13 | 1/1/0, 0.49 s, 205.7 MiB, 40 |
| `canonical_conflict` | 2/0/0, 0.04 s, 28.1 MiB, 13 | 0/0/0 (unmapped), 0.50 s, 203.4 MiB, 39 |
| `compressed_assets` | 0/0/0, 0.04 s, 27.6 MiB, 12 | 0/0/0, 0.45 s, 198.3 MiB, 39 |
| `large_50_pages` | 3/0/0, 0.07 s, 36.4 MiB, 61 | 3/0/0, 1.53 s, 318.3 MiB, 88 |
| `minimal_error_page` | 3/0/0, 0.04 s, 27.4 MiB, 11 | 1/0/2, 0.46 s, 193.1 MiB, 37 |
| `soft_404` | 1/0/0, 0.04 s, 27.8 MiB, 13 | 1/0/0, 0.46 s, 199.2 MiB, 41 |

Every FP and FN is explained by a concrete rule or threshold difference:

- **`nzw` FP `2` (`seo_metadata` `/a`, `warm_revalidation` `/a`)**: `such.meta.title` currently
  shares one rule ID for both missing `<title>` and suboptimal `<title>` length, whereas
  SquirrelScan separates `core/meta-title#meta-title` from `core/meta-title#meta-title-too-short`.
  On `/a` (`no_title: true`), `nzw` emits `a11y.doc.title_presence` (scored as TP `missing_title`)
  and `such.meta.title` (scored as FP `suboptimal_title_length`).
- **`SquirrelScan` FP `1` (`near_threshold` `/twenty9`)**: SquirrelScan enforces a 30-character
  minimum title length (flagging both 9-char `/tiny` and 29-char `/twenty9`, passing 30-char
  `/thirty`); `nzw` uses a 10–60 character range (flagging `/tiny` only).
- **`SquirrelScan` FN `2` (`minimal_error_page` `/gone`)**: SquirrelScan skips 404 bodies, so it
  reported only `links/broken-links#broken-links` on `/`; `nzw` deliberately keeps user-facing
  accessibility checks (`a11y.doc.title_presence`, `a11y.doc.lang`) active on error responses.

Workloads still differ (SquirrelScan evaluates ~259 rules and makes more requests per site), so
timing and RSS numbers describe each tool doing its own work on loopback fixtures, not a
like-for-like speed claim. `netzzwergenwacht-b9p` stays open until `SiteOne Crawler` is installed,
mapped and run head-to-head (explicitly retained in scope — not descoped; tracked alongside
`SquirrelScan 0.0.199` under `netzzwergenwacht-cmm.5`).

#### Follow-up: `such.meta.title_length` split (2026-12-30, `netzzwergenwacht-1df`)

Split `<title>` length heuristics into a distinct rule ID `such.meta.title_length` (separate from
missing `<title>` presence `such.meta.title`; `CACHE_RULES_VERSION = 3`, 299 registered rules) and
remapped `suboptimal_title_length` → `such.meta.title_length` in `scripts/benchmark/classes.json`.
Re-running the affected scenarios (`--tools nzw --scenarios seo_metadata,warm_revalidation,near_threshold --reps 1`):

| Scenario | Status | TP | FP | FN | Cold wall | RSS | Requests | Warm `304` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `seo_metadata` | ok | 3 | 0 | 0 | 0.08 s | 28.1 MiB | 13 | — |
| `warm_revalidation` | ok | 3 | 0 | 0 | 0.04 s | 28.1 MiB | 13 | 3 |
| `near_threshold` | ok | 1 | 0 | 0 | 0.04 s | 27.9 MiB | 13 | — |

*(The earlier `75d8a0c` cross-tool table above is kept unmodified as recorded history.)*

### Cross-tool refresh: `nzw 0.5.0-alpha.1` (`c2b94df`) vs `SquirrelScan 0.0.199` (2026-12-31, `netzzwergenwacht-cmm.5`)

Upgraded `squirrel` to `0.0.199` (signature-verified; report `schemaVersion` bumped from `1.30` to
`1.32` in `scripts/benchmark/tools.json`) and installed `SiteOne Crawler 2.5.1.20260627` (native
Rust binary via Homebrew; JSON parser integration pending).

Run: `python3 scripts/benchmark/run.py --tools nzw,squirrel --reps 3` (`c2b94df`, macOS 27.0.1
arm64, 8 CPUs, every score identical across all 3 repetitions):

| Tool | TP | FP | FN | Precision | Recall | F1 | Scenarios scored |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `nzw 0.5.0-alpha.1` (`c2b94df`) | 23 | 0 | 0 | 1.00 | 1.00 | 1.00 | 15 of 15 |
| `SquirrelScan 0.0.199` | 18 | 1 | 2 | 0.95 | 0.90 | 0.92 | 14 of 15 (`spa_rendered_link` unverified: cloud rendering only) |

> **Denominator note:** Over the **comparable subset** (14 shared scenarios, 11 shared classes):
>
> - `nzw 0.5.0-alpha.1`: TP `20` / FP `0` / FN `0` (precision `1.00`, recall `1.00`, F1 `1.00`)
> - `SquirrelScan 0.0.199`: TP `18` / FP `1` / FN `2` (precision `0.95`, recall `0.90`, F1 `0.92`)

| Scenario | `nzw` (TP/FP/FN, wall, RSS, req) | `SquirrelScan 0.0.199` (TP/FP/FN, wall, RSS, req) |
| --- | --- | --- |
| `clean` | 0/0/0, 0.07 s, 27.6 MiB, 12 | 0/0/0, 0.72 s, 216.5 MiB, 40 |
| `seo_metadata` | 3/0/0, 0.04 s, 28.1 MiB, 13 | 3/0/0, 0.85 s, 216.4 MiB, 36 |
| `accessibility` | 2/0/0, 0.04 s, 27.9 MiB, 12 | 2/0/0, 0.75 s, 213.3 MiB, 39 |
| `broken_links` | 1/0/0, 0.04 s, 27.6 MiB, 12 | 1/0/0, 0.51 s, 215.1 MiB, 37 |
| `exposed_secret` | 1/0/0, 0.04 s, 27.5 MiB, 11 | 1/0/0, 0.50 s, 211.6 MiB, 37 |
| `redirect_chain` | 1/0/0, 0.04 s, 27.5 MiB, 13 | 1/0/0, 0.50 s, 216.7 MiB, 41 |
| `duplicate_titles` | 1/0/0, 0.04 s, 27.7 MiB, 12 | 1/0/0, 0.51 s, 219.0 MiB, 39 |
| `spa_rendered_link` | 1/0/0, 2.74 s, 207.2 MiB, 16 | unverified (cloud rendering only) |
| `warm_revalidation` | 3/0/0, 0.04 s, 28.2 MiB, 13 (`304=3`) | 3/0/0, 0.55 s, 218.8 MiB, 40 (`304=5`) |
| `near_threshold` | 1/0/0, 0.17 s, 28.1 MiB, 13 | 1/1/0, 0.51 s, 218.3 MiB, 39 |
| `canonical_conflict` | 2/0/0, 0.07 s, 28.1 MiB, 13 | 0/0/0 (unmapped), 0.50 s, 216.0 MiB, 38 |
| `compressed_assets` | 0/0/0, 0.04 s, 27.6 MiB, 12 | 0/0/0, 0.51 s, 216.3 MiB, 39 |
| `large_50_pages` | 3/0/0, 0.08 s, 36.7 MiB, 61 | 3/0/0, 1.46 s, 330.2 MiB, 88 |
| `minimal_error_page` | 3/0/0, 0.04 s, 27.5 MiB, 11 | 1/0/2, 0.56 s, 208.1 MiB, 33 |
| `soft_404` | 1/0/0, 0.04 s, 27.8 MiB, 13 | 1/0/0, 0.72 s, 209.6 MiB, 38 |

`SquirrelScan 0.0.199` shows the same threshold and error-body behaviour as `0.0.191` (FP on
29-char `/twenty9`, 2 FNs on `/gone` 404 body). Workloads still differ across tools, so these
fixture results do not prove general superiority over real applications.
`SiteOne Crawler 2.5.1.20260627` is now installed locally and integrated below.

### Three-tool run: `nzw 0.5.0-alpha.1` (`daaf7d2`) vs `SquirrelScan 0.0.199` vs `SiteOne Crawler 2.5.1` (2026-12-31, `netzzwergenwacht-cmm.5`, `netzzwergenwacht-b9p`)

Added a `SiteOne` adapter to `scripts/benchmark/run.py` (passing `--no-cache` on cold runs so
SiteOne's default disk HTTP cache does not pollute scenarios) and mapped the 6 defect classes with
exact per-page or site-level JSON evidence in `scripts/benchmark/classes.json`:

- `missing_title` → `tables.seo.rows[].title == ""`
- `missing_meta_description` → `tables.seo.rows[].description == ""`
- `missing_h1` → `tables.seo.rows[].h1 == ""`
- `broken_internal_link` → `tables['404'].rows` non-empty
- `internal_redirect_chain` → `tables.redirects.rows` non-empty
- `duplicate_title` → `tables['non-unique-titles'].rows` non-empty

`image_missing_alt` and `missing_lang` are **not** mapped for SiteOne because its JSON output
exposes site-level counts only (`tables.accessibility.rows`) without per-page URLs. `exposed_secret`,
`suboptimal_title_length`, `canonical_loop`, `noindex_canonical_conflict` and `soft_404` are not
emitted in SiteOne's JSON report.

Run: `python3 scripts/benchmark/run.py --tools nzw,squirrel,siteone --reps 3` (`daaf7d2`,
macOS 27.0.1 arm64, 8 CPUs, run ID `20261231T100435Z`, every score identical across all 3
repetitions):

| Tool | Scored classes | Scenarios scored | TP | FP | FN | Precision | Recall | F1 | `large_50_pages` wall / CPU / RSS | `warm_revalidation` 304s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `nzw 0.5.0-alpha.1` (`daaf7d2`) | 13 | 15 of 15 | 23 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.08 s / 0.07 s / 36.4 MiB | 3 |
| `SquirrelScan 0.0.199` | 11 | 14 of 15 *(SPA: cloud only)* | 18 | 1 | 2 | 0.95 | 0.90 | 0.92 | 1.14 s / 1.87 s / 333.6 MiB | 5 |
| `SiteOne Crawler 2.5.1.20260627` | 6 | 14 of 15 *(SPA: HTTP-only)* | 12 | 0 | 1 | 1.00 | 0.92 | 0.96 | 7.02 s / 0.19 s / 23.4 MiB | 0 *(no 304)* |

> **Denominator note:** Each tool is scored over the classes it emits with verifiable attribution
> (`nzw`: 13, `SquirrelScan`: 11, `SiteOne`: 6). Do not read the headline F1 values as identical
> denominators. SiteOne's single FN (`minimal_error_page` `/gone`) occurs because it skips 404 HTML
> bodies, matching SquirrelScan. SiteOne's cold wall time (~2.1 s on 3-page fixtures, 7.02 s on
> 52 pages) reflects its low default RPS/pacing and is not CPU-bound (0.03–0.19 s CPU, 21–23 MiB RSS).
> In the `20261231T100435Z` log, SiteOne's version line carried ANSI escapes around `Version:`,
> causing a spurious version-mismatch flag; stripped in the follow-up one-line regex fix in
> `scripts/benchmark/run.py`.

Synthetic fixtures still do not prove real-world superiority; empirical validation continues under
`netzzwergenwacht-cmm.6`.
