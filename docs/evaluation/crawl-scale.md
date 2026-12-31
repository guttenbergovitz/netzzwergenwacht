# Crawl scale at 100, 1,000 and 10,000 pages

Date: 2026-12-01. Delivers bead `netzzwergenwacht-hx7`.

## Method

`scripts/benchmark/scale.py` (`task bench:scale`) serves a deterministic tree: page `i` links to
pages `10i+1` to `10i+10`, so the site is wide and depth grows with size. Every page references two
shared assets (to measure resource deduplication) and one image of its own (to reach the resource
bound). For each size it runs the release `nzw scan` binary with `--strategy http
--no-auto-instruments --max-pages <size> --max-depth 10`:

- **cold**: fresh evidence store, repeated three times;
- **warm**: the same store again, so unchanged pages can revalidate with `304`;
- **recovery**: fresh store, killed with `SIGKILL` at half the cold wall time, then run again;
- **deadline**: fresh store with `--audit-timeout-secs` set to about a third of the cold wall time.

Each run executes in its own measuring interpreter (wall time, CPU, peak RSS of the largest single
process). Coverage, timings (`execution_ms`, `persistence_ms`, new in the scan report) and the
store error come from the scan's own JSON report; store size is the `evidence.db*` files on disk.

Environment: macOS 27.0.1, arm64, 8 CPUs, 16 GiB, nzw `0.2.0-alpha.1` (`c27adbd`), loopback
fixture served by Python's threading HTTP server. These numbers describe this machine and this
fixture only. They are not product capabilities and must not be quoted as such.

## Results

Medians of three cold runs; the other columns are single runs.

| Pages | Cold wall | CPU | Peak RSS | Analysed | Queue rejections | Complete | Resources fetched / discovered | Store | Execution / persistence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 100 | 0.24 s | 0.21 s | 62 MiB | 100 | 0 | yes | 102 / 102 | 5.0 MiB | 0.04 s / 0.15 s |
| 1,000 | 2.34 s | 2.30 s | 388 MiB | 1,000 | 0 | yes | 1,002 / 1,002 | 50.5 MiB | 0.4 s / 1.8 s |
| 10,000 | 13.1 s | 12.9 s | 1,554 MiB | 5,100 | 4,900 | no | 1,024 / 5,102 | 256.9 MiB | 2.2 s / 10.6 s |

| Pages | Warm wall | Warm `304` | Resumed after kill | Deadline run |
| --- | --- | --- | --- | --- |
| 100 | 0.25 s | 99 | 0.24 s, 100 analysed | 1 s budget: 0.2 s, complete, stored |
| 1,000 | 2.50 s | 255 | 2.18 s, 1,000 analysed | 1 s budget: 1.48 s, crawl complete, **evidence not stored** |
| 10,000 | 15.3 s | 255 | 12.8 s, 5,099 analysed | 5 s budget: 7.53 s, 5,099 analysed, **evidence not stored** |

Resource deduplication works as intended: the two shared assets are fetched once per crawl, so
1,000 pages cost 1,002 resource fetches. At 10,000 pages the resource bound (`max_pages * 8`,
clamped to 1,024) is reached and the remaining 4,078 resources are reported as skipped.

## Findings

Each finding has its own bead; none is fixed by this measurement.

1. **The frontier stopped a wide 10,000-page crawl at about 5,100 pages** (`netzzwergenwacht-oe0`,
   fixed: the cap is now 262,144 queued URLs; a rerun analysed all 10,000 pages).
   The queue bound (`max_pages * 4`, clamped to 4,096) is narrower than the tree's discovery wave,
   so 4,900 discoveries were rejected. The report is truthful (`complete: false`,
   `queue_rejections: 4900`), but `discovered_urls` excludes the rejected URLs, and the page
   budget is not used. Under this backpressure coverage also varied by one page between runs.
2. **Persistence dominates and grows linearly** (`netzzwergenwacht-5fr`). It takes 55 to 60
   percent of the wall time at 100 pages and about 80 percent from 1,000 pages up (about 2 ms per
   page), the store grows by about 50 KiB per page per
   run, and a warm run appends another copy (320 MiB after the second 5,100-page run). The cached
   page JSON is about 38 KiB per page, two thirds of it check statuses. Peak memory is about
   300 KiB per page.
3. **The audit deadline did not bound persistence tightly** (`netzzwergenwacht-k86`, fixed). With a
   5 s budget the 10,000-page run took 7.5 s, and with 1 s the 1,000-page run took 1.5 s. The
   deadline fires only when the write yields, and it rarely does. The evidence is then correctly
   reported as not stored and acceptance as `error`, so no partial result is presented as
   complete, but the wall-clock bound was not met. This corrected the earlier claim that
   persistence was bounded by the audit deadline. The store now yields between rows: with the
   same 5 s budget (measured under heavy unrelated machine load, load average 27 to 43)
   persistence stopped 0.004 to 0.64 s after the deadline instead of 2.3 s, and the 1,000-page
   run with a 1 s budget ended at 1.07 to 1.11 s instead of 1.48 s. Under that load the crawl's
   own post-acquisition analysis once ran 0.5 s past the deadline; that CPU work is not yet
   interruptible. A regression test (`large_persistence_stops_near_the_deadline`) fails without
   the yield points: a 4,000-page write ran 40 s against a 50 ms deadline in a debug build.
4. **Warm scans reused at most 256 cached pages** (`netzzwergenwacht-94y`, fixed: validators are
   loaded for up to the page budget and cached evidence is read per page; 999 of 999 and 9,999 of
   9,999 child pages now revalidate, though the warm run is barely faster because persistence
   still dominates). The cache query is
   limited to 256 rows, without ordering, so on the 1,000-page site only 255 pages revalidated
   and the warm run was no faster than the cold one.
5. **Recovery is correct but not cheaper.** The kill landed during persistence at both larger
   sizes, so the second run started from a checkpoint without stored evidence and re-acquired
   everything (as ADR 0039 requires). It completed with the same coverage. Cheaper recovery is
   tracked in `netzzwergenwacht-wi8`.

No disk-backed frontier or extra scheduling was added: the measurements point at the frontier
bound, persistence cost and the cache limit first.

## Follow-up: where persistence time goes (2026-12-01)

A sampling profile (`sample` on macOS) of a 10,000-page write, with a symbol-bearing release
build, attributed the persistence CPU roughly as: 39 percent Turso's MVCC index (key comparisons
in its skip list, which grow with the size of the single write transaction), 34 percent memory
allocation spread across all work, and 11 percent parsing and planning SQL, because every row
compiled its `INSERT` again.

Preparing each insert once per run removed the parsing cost. On 4,000 pages, three runs each:

| | Process CPU | Persistence |
| --- | --- | --- |
| Before | 9.50 to 9.75 s | 7.19 to 7.40 s |
| After | 7.80 to 7.94 s | 5.21 to 5.97 s |

Scaling is mildly superlinear rather than quadratic. On a quieter machine (load average about
4.5) each doubling of pages from 2,000 to 8,000 multiplied persistence time by 2.1 to 2.2 and
execution time by 2.15 to 2.35. The earlier 10,000-page figures (execution 13.9 s, persistence
41.8 s) were taken under load averages near 40 and overstated the trend. Part of the execution
growth comes from the Python fixture server, which serves all requests from one process: the
profile shows the crawler mostly waiting for responses during acquisition.

### Page bodies in crawl memory and cache

The fixture pages are about 1.4 KiB; real pages are often 30 to 200 KiB. With
`scale.py --page-kib 50`, 2,000 pages produced a 208.5 MiB store and 1.0 to 1.2 GiB peak RSS,
because each page report kept in memory and in the warm-scan cache still held the full HTML body,
although the crawl only reads the analysers back. Dropping the body after analysis gave 108.2 MiB
and 0.61 to 0.64 GiB, with every cold/warm equivalence and workbench/CLI equivalence test
unchanged. Time and CPU were not compared: the machine's load average was 50 to 60 during that
run.

## Follow-up: warm cache preservation, compact checks and report dropping (2026-12-30)

Measured on macOS 27.0.1, arm64, 8 CPUs, `nzw 0.5.0-alpha.1` (load average 1.6, 1 cold rep per
size, `scripts/benchmark/scale.py --sizes 100,1000,10000 --reps 1`).

Baseline `53932b0` (already includes `preserve_cached_page` skip on `304` and compact
`CheckStatus` encoding with `CACHE_RULES_VERSION = 2`):

| Pages | Cold wall | CPU | Peak RSS | Pages/s | Store | Persist | Warm wall (`304`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 100 | 0.19 s | 0.16 s | 57 MiB | 538 | 4.3 MiB | 80 ms | 0.18 s (`99`) |
| 1,000 | 1.77 s | 1.73 s | 326 MiB | 564 | 41.7 MiB | 1,346 ms | 1.64 s (`999`) |
| 10,000 | 22.87 s | 22.26 s | 2,560 MiB | 437 | 416.2 MiB | 16,837 ms | 22.23 s (`9,999`) |

On the 10,000-page run at `53932b0`, the warm run grew the store from 436.5 MB to 603.8 MB
(+167.3 MB instead of +436.5 MB) because unchanged `cached_page_json` rows were no longer
rewritten.

After removing `CrawlState::page_reports` (incremental `analysis_totals` + systemic clustering
from `page_diagnostics`) and pre-encoding `CachedPageEvidence` into compact JSON strings as each
page completes (dropping per-page `CheckStatus` heap structs before persistence):

| Pages | Cold wall | CPU | Peak RSS | Pages/s | Store | Persist | Warm wall (`304`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 100 | 0.18 s | 0.17 s | 56 MiB | 566 | 4.3 MiB | 79 ms | 0.18 s (`99`) |
| 1,000 | 1.47 s | 1.67 s | 315 MiB | 679 | 41.7 MiB | 1,049 ms | 1.51 s (`999`) |
| 10,000 | 20.19 s | 22.09 s | 2,487 MiB | 495 | 416.2 MiB | 14,077 ms | 21.18 s (`9,999`) |

At 10,000 pages this cut cold persistence from 16.84 s to 14.08 s (-16.4%), cold wall time from
22.87 s to 20.19 s (+13.3% throughput) and peak RSS from 2,560 MiB to 2,487 MiB (-73 MiB). Peak
RSS remains dominated by buffering the entire crawl and its single `BEGIN CONCURRENT` MVCC write
transaction in memory; larger RSS reductions require streaming/batched persistence
(`netzzwergenwacht-wi8`).

## Follow-up: staged per-page durable recovery (2026-12-30, `wi8`)

Measured at `7a78815` (`MIGRATION_V14` `staged_crawl_pages`, `STAGE_BATCH_SIZE = 16`, 1 cold rep
per size, `scripts/benchmark/scale.py --sizes 100,1000,10000 --reps 1`):

| Pages | Cold wall | CPU | Peak RSS | Store (after cleanup) | Persist | Warm wall (`304`) | Resumed after kill |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 100 | 0.25 s | 0.19 s | 68 MiB | 6.9 MiB | 124 ms | 0.18 s (`99`) | 0.18 s |
| 1,000 | 1.64 s | 1.75 s | 316 MiB | 67.5 MiB | 1,094 ms | 1.59 s (`999`) | 1.59 s |
| 10,000 | 25.29 s | 23.31 s | 2,345 MiB | 673.8 MiB | 18,164 ms | 22.04 s (`9,999`) | 17.06 s |

On the 10,000-page forced-kill recovery run (killed during final persistence), the resumed scan
reconstructed **all 10,000 pages** from `staged_crawl_pages` in **1.35 s** execution time with
`fetched_urls = 0`, `reused_evidence_urls = 10,000`, and only 1,032 fixture requests (subresources
only — zero HTML pages re-fetched), cutting resumed wall time from 21.55 s to 17.06 s (-20.8%).

Trade-off observed honestly: staging writes page JSON before final `record_crawl` commits, so cold
10,000-page wall time rose from 20.19 s to 25.29 s (+25.3%), cold persistence from 14.08 s to
18.16 s, and the store file grew from 416.2 MiB to 673.8 MiB (+61.9%) because deleting staged rows
leaves free MVCC pages in the database file rather than shrinking it. Reusing `staged_crawl_pages`
rows directly as the final `page_validators` cache (or a separate temp staging DB file) would
remove that double write.

## Follow-up: disposable JSONL staging (2026-12-30, `1hn`)

Replaced file-backed `staged_crawl_pages` writes with a disposable owner-only JSONL file under
`<evidence_dir>/.staging/` (`sync_data()` per batch, `unlink` on cleanup, SQLite fallback kept for
in-memory stores) and aligned `STAGE_BATCH_SIZE` and `checkpoint_progress` at `64` pages (avoiding
1,000 `fsync`s on a 10,000-page crawl). Measured at `7e95a53` (`scripts/benchmark/scale.py --sizes
100,1000,10000 --reps 1`):

| Pages | Cold wall | CPU | Peak RSS | Pages/s | Store (after cleanup) | Persist | Warm wall (`304`) | Resumed after kill |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 100 | 0.19 s | 0.17 s | 58 MiB | 538 | 4.3 MiB | 78 ms | 0.18 s (`99`) | 0.13 s |
| 1,000 | 1.53 s | 1.67 s | 314 MiB | 654 | 41.7 MiB | 967 ms | 1.47 s (`999`) | 1.31 s |
| 10,000 | 19.63 s | 20.04 s | 2,321 MiB | 509 | 416.3 MiB | 15,008 ms | 16.32 s (`9,999`) | 16.57 s |

Compared with SQLite staging (`7a78815`) on 10,000 pages: store size dropped from **673.8 MiB back
to 416.3 MiB (-257.5 MiB, zero MVCC bloat)**, cold wall fell from **25.29 s to 19.63 s (-22.4%,
faster than the 22.87 s baseline)**, warm wall fell from **22.04 s to 16.32 s (-26.0%)**, and
resumed recovery stayed fast at **16.57 s** (1,000-page persistence fell below 1 s at **967 ms**).

## Follow-up: batched `page_validators` writes and zero-clone scan report (2026-12-30, `1mo`)

Two changes cut peak memory sharply while keeping the immutable run evidence (`runs`, `pages`,
`page_findings`, `finding_evidence`, `resources`, `page_resources`, `systemic_issues`,
`graph_results`, `dwarf_totals`, `verdicts`) atomic inside one `BEGIN CONCURRENT` transaction:

1. Moved warm-scan cache writes (`page_validators`) into bounded post-commit transactions of
   `VALIDATOR_BATCH_SIZE = 256` rows (`src/evidence_store/write.rs`, `src/evidence_store.rs`),
   preventing Turso's MVCC skip list from holding thousands of ~38 KiB cached JSON blobs in one
   transaction.
2. Moved `page_diagnostics`, `resources`, `systemic_issues` and `graph_results` out of
   `CrawlSummary` into `ScanReport` via `build_scan_report` (`src/cli/scan.rs`) when the requested
   output format (`json`, `text`, `markdown`, `html`, `sarif`) does not read them from `summary`.

Measured on `bb27d6a` working tree (`scripts/benchmark/scale.py --sizes 100,1000,10000 --reps 1`):

| Pages | Cold wall | CPU | Peak RSS | Pages/s | Store | Persist | Warm wall (`304`) | Resumed after kill |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 100 | 0.18 s | 0.18 s | 58 MiB | 552 | 4.3 MiB | 79 ms | 0.20 s (`99`) | 0.14 s |
| 1,000 | 1.56 s | 1.69 s | 196 MiB | 642 | 41.7 MiB | 1,003 ms | 1.57 s (`999`) | 1.33 s |
| 10,000 | 19.58 s | 19.75 s | 1,490 MiB | 511 | 416.2 MiB | 14,981 ms | 17.38 s (`9,999`) | 17.41 s |

Compared with `7e95a53` (`1hn`):

- **1,000 pages Peak RSS:** `314 MiB` → **`196 MiB`** (**-118 MiB / -37.6%**)
- **10,000 pages Peak RSS:** `2,321 MiB` → **`1,490 MiB`** (**-831 MiB / -35.8%**, and
  **-1,070 MiB / -41.8%** below the `2,560 MiB` `53932b0` baseline)
- Cold throughput slightly improved (**511 pages/s** vs 509) with identical store size
  (**416.2 MiB**).

Further RSS reductions (for example, streaming `preencoded_cached_page_json` directly from the
disposable JSONL staging file instead of keeping `page_validators` JSON in RAM during the crawl)
were not pursued in this slice.

## Follow-up: cross-tool scale comparison at 100 and 1,000 pages (2026-12-31, `netzzwergenwacht-cmm.1`)

Measured on `ScaleServer` (macOS 27.0.1, arm64, 8 CPUs, `--max-depth 10`, loopback; `SiteOne`
passed `--max-reqs-per-sec=500` and `--no-cache` so polite pacing did not dominate wall time):

| Tool | `100` pages (wall / CPU / RSS) | `1,000` pages (wall / CPU / RSS) | Persistence |
| --- | --- | --- | --- |
| `nzw 0.5.0-alpha.1` (`6de2c88`, incl. live `AssetGraph`) | `0.24 s / 0.20 s / 59 MiB` (`422 p/s`) | `1.95 s / 2.08 s / 197 MiB` (`514 p/s`) | Full atomic Turso DB (`4.6` / `43.3 MiB`, `persist=99` / `1,392 ms`) |
| `SiteOne Crawler 2.5.1.20260627` | `2.08 s / 0.09 s / 26.0 MiB` (`110` URLs) | `4.34 s / 1.26 s / 41.8 MiB` (`1,010` URLs) | JSON export only (no SQL/MVCC DB) |
| `SquirrelScan 0.0.199` | `3.65 s / 3.15 s / 361.8 MiB` (`235` reqs) | `17.93 s / 17.88 s / 685.4 MiB` (`1,538` reqs) | SQLite content store + Bun/TS runtime |

Honest trade-off:

- At 1,000 pages, `nzw` (including live `AssetGraph` write-through, `warm 304=999` and kill/resume
  in `2.38 s`) is **9.2× faster** and uses **3.5× less RAM** than `SquirrelScan 0.0.199`, and is
  **2.2× faster** than `SiteOne Crawler 2.5.1`.
- `SiteOne Crawler 2.5.1` uses **4.7× less peak RSS** (`41.8 MiB` vs `197 MiB`) because it emits
  JSON directly without retaining an embedded MVCC database transaction or warm-revalidation cache.
- Adding live `AssetGraph` write-through (`MIGRATION_V16`) between `bb27d6a` and `6de2c88` added
  only **+1 MiB RSS** (`196` → `197 MiB`) and **+1.6 MiB** store size (`41.7` → `43.3 MiB`) at
  1,000 pages (`persist` `1,003` → `1,392 ms`).


