+++
title = "Benchmarks and evaluation"
description = "Synthetic loopback fixture benchmarks (15 scenarios) and crawl-scale measurements (100, 1,000 and 10,000 pages) with explicit denominator and methodology caveats."
weight = 4
+++

NetzZwergenWacht publishes reproducible loopback benchmarks under `scripts/benchmark/` (`docs/evaluation/fixture-benchmark.md` and `docs/evaluation/crawl-scale.md`). **None of these measurements represent real production websites**; they verify regressions, memory usage and concrete detection gaps on controlled fixtures.

## Reproduce locally

```bash
task bench:fixtures    # runs scripts/benchmark/run.py
task bench:scale       # runs scripts/benchmark/scale.py
python3 scripts/benchmark/run.py --self-test
```

## Fixture detection benchmark (15 scenarios)

Latest three-tool run (`2026-12-31`, commit `daaf7d2`, run ID `20261231T100435Z`, macOS `27.0.1` arm64, 8 CPUs, `3` repetitions per scenario, `--tools nzw,squirrel,siteone --reps 3`, identical scores across every repetition):

| Tool | Scored classes | Scenarios scored | TP | FP | FN | Precision | Recall | F1 | `large_50_pages` wall / CPU / RSS | `warm_revalidation` `304` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `nzw 0.5.0-alpha.1` (`daaf7d2`) | 13 | 15 of 15 | 23 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.08 s / 0.07 s / 36.4 MiB | 3 |
| `SquirrelScan 0.0.199` | 11 | 14 of 15 (`spa_rendered_link`: cloud only) | 18 | 1 | 2 | 0.95 | 0.90 | 0.92 | 1.14 s / 1.87 s / 333.6 MiB | 5 |
| `SiteOne Crawler 2.5.1.20260627` | 6 | 14 of 15 (`spa_rendered_link`: HTTP-only) | 12 | 0 | 1 | 1.00 | 0.92 | 0.96 | 7.02 s / 0.19 s / 23.4 MiB | 0 (no `304`) |

> **Denominator note:** each tool is scored over the classes it emits with verifiable attribution (`nzw`: 13, `SquirrelScan`: 11, `SiteOne`: 6). Do **not** read the headline F1 values as identical denominators. `image_missing_alt` and `missing_lang` are not mapped for SiteOne because its JSON emits site-level aggregates only without per-page URLs. Both SquirrelScan and SiteOne skip 404 HTML bodies (`minimal_error_page` `/gone`).

Workloads differ across tools (SquirrelScan evaluates 380+ rules and probes more paths; SiteOne uses low default RPS pacing). Do not quote fixture timing or RSS numbers as general real-world superiority. Earlier runs (`75d8a0c` vs `SquirrelScan 0.0.191` and `1aa89fe` `such.meta.title_length` split) are retained in `docs/evaluation/fixture-benchmark.md`.

## Crawl scale benchmark (100 / 1,000 / 10,000 pages)

Measured with `scripts/benchmark/scale.py --sizes 100,1000,10000 --reps 1` on a synthetic wide tree (macOS `27.0.1` arm64, 8 CPUs, `--strategy http --no-auto-instruments --max-depth 10`):

### Latest measurement (`bb27d6a` working tree, batched `page_validators` + zero-clone scan report)

| Pages | Cold wall | CPU | Peak RSS | Pages/s | Store | Persist | Warm wall (`304`) | Resumed after kill |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 100 | 0.18 s | 0.18 s | 58 MiB | 552 | 4.3 MiB | 79 ms | 0.20 s (`99`) | 0.14 s |
| 1,000 | 1.56 s | 1.69 s | **196 MiB** | 642 | 41.7 MiB | 1,003 ms | 1.57 s (`999`) | 1.33 s |
| 10,000 | 19.58 s | 19.75 s | **1,490 MiB** | 511 | 416.2 MiB | 14,981 ms | 17.38 s (`9,999`) | 17.41 s |

### Peak RSS progression at 10,000 pages

| Milestone | Peak RSS (10,000 pages) | Cold wall | Store size |
| --- | --- | --- | --- |
| Compact checks + `preserve_cached_page` (`53932b0`) | 2,560 MiB | 22.87 s | 416.2 MiB |
| Drop `page_reports` + pre-encoded cache JSON | 2,487 MiB | 20.19 s | 416.2 MiB |
| Disposable JSONL staging (`7e95a53`) | 2,321 MiB | 19.63 s | 416.3 MiB |
| Batched `page_validators` (`256`) + zero-clone `ScanReport` (`bb27d6a`) | **1,490 MiB** (`-41.8%` vs `53932b0`) | 19.58 s | 416.2 MiB |

### Cross-tool scale comparison (`100` / `1,000` pages, `6de2c88`)

| Tool | `100` pages (wall / CPU / RSS) | `1,000` pages (wall / CPU / RSS) | Store |
| --- | --- | --- | --- |
| `nzw 0.5.0-alpha.1` (`6de2c88`, incl. live `AssetGraph`) | 0.24 s / 0.20 s / 59 MiB | **1.95 s** / 2.08 s / 197 MiB | Turso DB (`43.3 MiB`) |
| `SiteOne Crawler 2.5.1` (`--max-reqs-per-sec=500`) | 2.08 s / 0.09 s / **26.0 MiB** | 4.34 s / 1.26 s / **41.8 MiB** | JSON only (no DB) |
| `SquirrelScan 0.0.199` | 3.65 s / 3.15 s / 361.8 MiB | 17.93 s / 17.88 s / 685.4 MiB | SQLite + Bun/TS |

At 1,000 pages, `nzw` is **9.2× faster** and uses **3.5× less RSS** than `SquirrelScan 0.0.199`, and is **2.2× faster** than `SiteOne Crawler 2.5.1` (`SiteOne` holds **4.7× less RSS** without an MVCC DB). Adding live `AssetGraph` write-through added only **+1 MiB RSS** at 1,000 pages.

### What these scale numbers do and do not show

- They **do** show that resource deduplication, `304` warm revalidation (`9,999 / 9,999` child pages), disposable JSONL staging (zero MVCC bloat) and batched `page_validators` writes reduce peak memory sharply without breaking atomic run evidence.
- They **do not** measure full browser-rendered crawls of real production sites over the public internet with heavy assets, rate limits or third-party scripts.

Full raw notes live in [`docs/evaluation/fixture-benchmark.md`](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/evaluation/fixture-benchmark.md), [`docs/evaluation/crawl-scale.md`](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/evaluation/crawl-scale.md) and the anonymised four-site corpus evaluation in [`docs/evaluation/real-world-corpus.md`](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/evaluation/real-world-corpus.md).
