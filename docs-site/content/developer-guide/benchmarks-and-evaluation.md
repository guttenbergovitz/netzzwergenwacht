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

Cross-tool run (`2026-12-30`, commit `75d8a0c`, macOS `27.0.1` arm64, 8 CPUs, `3` repetitions per scenario, `--tools nzw,squirrel,siteone --reps 3`, identical scores across every repetition):

| Tool | TP | FP | FN | Precision | Recall | F1 | Scenarios scored |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `nzw 0.5.0-alpha.1` (`75d8a0c`) | 23 | 2 | 0 | 0.92 | 1.00 | 0.96 | 15 of 15 |
| `SquirrelScan 0.0.191` | 18 | 1 | 2 | 0.95 | 0.90 | 0.92 | 14 of 15 (`spa_rendered_link` unverified: cloud rendering only) |
| `SiteOne Crawler` | — | — | — | — | — | — | unverified (binary not installed on `PATH`) |

> **Denominator note:** do **not** quote the headline F1 figures above head-to-head. `nzw` scores 15 scenarios and 13 classes; `SquirrelScan` scores 14 scenarios and the 11 classes with verified mappings (`spa_rendered_link`, `canonical_loop` and `noindex_canonical_conflict` are excluded for SquirrelScan). Over the **comparable subset** (14 shared scenarios, 11 shared classes at `75d8a0c`):
>
> - `nzw 0.5.0-alpha.1`: TP `20` / FP `2` / FN `0` (precision `0.91`, recall `1.00`, F1 `0.95`).
> - `SquirrelScan 0.0.191`: TP `18` / FP `1` / FN `2` (precision `0.95`, recall `0.90`, F1 `0.92`).

### Follow-up: `such.meta.title_length` split (`1aa89fe`)

The two `nzw` false positives on `75d8a0c` (`seo_metadata` `/a`, `warm_revalidation` `/a`) came from `such.meta.title` sharing one rule ID for both missing `<title>` and suboptimal length. Splitting `such.meta.title_length` (`CACHE_RULES_VERSION = 3`, **299 rules**) eliminated both FPs on re-run:

| Scenario | TP | FP | FN | Cold wall | RSS | Requests | Warm `304` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `seo_metadata` | 3 | 0 | 0 | 0.08 s | 28.1 MiB | 13 | — |
| `warm_revalidation` | 3 | 0 | 0 | 0.04 s | 28.1 MiB | 13 | 3 |
| `near_threshold` | 1 | 0 | 0 | 0.04 s | 27.9 MiB | 13 | — |

Workloads also differ: SquirrelScan evaluates ~259 rules and makes ~36–41 requests per small site versus `nzw`'s 11–13 requests. Do not quote timing or RSS numbers from this fixture as a like-for-like speed benchmark.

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

### What these scale numbers do and do not show

- They **do** show that resource deduplication, `304` warm revalidation (`9,999 / 9,999` child pages), disposable JSONL staging (zero MVCC bloat) and batched `page_validators` writes reduce peak memory sharply without breaking atomic run evidence.
- They **do not** measure full browser-rendered crawls of real production sites over the public internet with heavy assets, rate limits or third-party scripts.

Full raw notes live in [`docs/evaluation/fixture-benchmark.md`](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/evaluation/fixture-benchmark.md) and [`docs/evaluation/crawl-scale.md`](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/evaluation/crawl-scale.md).
