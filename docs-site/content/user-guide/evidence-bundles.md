+++
title = "Evidence store and bundles"
description = "How .nzw/evidence stores runs, how disposable JSONL crawl staging recovers interrupted scans, how warm revalidation works and how to verify exported ZIP bundles offline."
weight = 10
+++

NetzZwergenWacht keeps captured observations, findings, verdicts and warm-scan caches separate from human prose. Every interface reads back the stored verdict instead of recomputing it at display time.

## The local evidence store (`.nzw/evidence`)

By default, `nzw check` and `nzw scan` record runs in `.nzw/evidence/evidence.db` (embedded Turso database, `SCHEMA_VERSION = 17`). Use `--evidence-dir <dir>` on `nzw scan` or `nzw mcp` to point at another directory.

Key persistence guarantees:

- **Atomic run evidence:** immutable run tables (`runs`, `pages`, `page_findings`, `finding_evidence`, `resources`, `page_resources`, `systemic_issues`, `graph_results`, `dwarf_totals`, `verdicts`) commit inside a single `BEGIN CONCURRENT` transaction.
- **Batched cache writes:** warm-scan cache entries (`page_validators`) are written in bounded post-commit batches (`VALIDATOR_BATCH_SIZE = 256`), keeping Peak RSS low on large crawls (measured at `1,490 MiB` on a synthetic 10,000-page crawl; see [Benchmarks and evaluation](@/developer-guide/benchmarks-and-evaluation.md)).
- **No raw HTML bodies in persisted JSON:** `http.body_text` stays in memory during analysis and is dropped before persistence. Reloaded snapshots report body-dependent offline checks as `Unavailable` rather than empty passes.
- **Bounded deadline yields:** large writes yield between rows so persistence stops close to `--audit-timeout-secs`. If persistence is interrupted, the run is never recorded as complete.

## Disposable crawl staging and recovery

During `nzw scan`, completed pages are buffered and flushed every `STAGE_BATCH_SIZE = 64` pages to an owner-only disposable JSONL file under `<evidence_dir>/.staging/`.

- **Unique staging per run:** each scan derives its own staging identifier (`scan_run_id(&seed)`) so parallel scans of the same target do not mix staging files.
- **Freshness TTL:** restored staged pages must be within **24 hours** (`STAGED_PAGE_TTL_SECS = 86_400`), match the current target scope and match `CACHE_RULES_VERSION = 10`.
- **Honest validation on restore:** `PartiallyInvestigated` entries and entries with `report: None` are skipped, final URLs are deduplicated, and `checkpoint_progress` never advances after a failed flush.
- **Corrupt JSONL handling:** only a corrupt **trailing** line (a mid-write `SIGKILL` torn tail) is tolerated during restore. Any corrupt **interior** line fails loudly (`InvalidData`) instead of silently dropping evidence.
- **Automatic cleanup:** staging files are unlinked after final run persistence commits.

## Warm revalidation

Subsequent `nzw scan` runs against the same store reuse cached page validators (`ETag` / `Last-Modified`) and send conditional requests:

- Unchanged pages returning `304 Not Modified` preserve their cached evidence and skip rewriting unchanged `cached_page_json` rows.
- Whenever rule semantics change (for example splitting `such.meta.title_length` from `such.meta.title`), `CACHE_RULES_VERSION` is bumped (currently `10`), invalidating incompatible cached entries automatically.

## Verifiable evidence bundles (`ADR 0059`)

For cross-team handoff or external orchestrators, NetzZwergenWacht defines a deterministic stored-ZIP evidence bundle format with `manifest.json`, per-file SHA-256 hashes and a privacy guard excluding sensitive probe markers and credentials.

- **Exporting:** `evidence_bundle::export_bundle_atomic` is implemented in the Rust library (`src/evidence_bundle.rs`). Wiring bundle export into the CLI and desktop Workbench UI is a follow-up task.
- **Verifying offline:** `nzw evidence verify` inspects a bundle in place without extracting it to disk:

```bash
# Check internal manifest consistency only
nzw evidence verify audit-bundle.zip

# Check internal consistency AND match an independently received SHA-256 digest
nzw evidence verify audit-bundle.zip --sha256 <hex-digest> --require-external-digest --format json
```

### Separating internal consistency from external digest

`nzw evidence verify` reports two independent statuses:

| Field | Possible values | Meaning |
| --- | --- | --- |
| `internal_consistency` | `pass` / `fail` | Archive structure, `manifest.json` and member SHA-256 hashes match internally |
| `external_digest` | `matched` / `mismatched` / `absent` | Comparison against the operator-supplied `--sha256` digest from an independent channel |

## Content-addressed screenshots (`netzzwergenwacht-p31`)

Viewport and optional full-page PNG captures stay outside `EvidenceSnapshot` and `AuditReport` JSON payloads. Identical captures share one blob by SHA-256 digest inside `screenshot_blobs`, and query secrets are redacted from URLs stored in `run_screenshots`:

```bash
# Capture viewport + full-page PNGs for a run
nzw evidence screenshots capture --run-id run-1 --full-page https://example.org

# List retained screenshots for one run
nzw evidence screenshots list run-1 --format json

# Compare screenshots between two runs (unchanged / changed with VisualPixelDiff / added / missing_in_current)
nzw evidence screenshots diff run-1 run-2
```

When two captures differ by SHA-256, `compare_run_screenshots` decodes both PNGs with pure-Rust
`png = "0.18.1"` (bounded to `4096 × 4096` pixels, per-channel RGBA threshold `4`) and reports
`VisualPixelDiff`: `dimensions_changed`, `compared_pixels`, `changed_pixels`,
`changed_ratio_bps` (`0..=10_000`) and `changed_bbox` (`[x, y, width, height]`). Unreadable or
oversized images report `pixel_diff: null` (`unavailable`) instead of zero change. Raw PNG bytes
never enter LLM/MCP context.

### Exit codes for `nzw evidence verify`

| Code | Condition |
| --- | --- |
| `0` | `internal_consistency: pass` and `external_digest: matched` (or `absent` when `--require-external-digest` is not set) |
| `1` | `internal_consistency: fail` or `external_digest: mismatched` |
| `2` | Unreadable bundle, invalid path or malformed archive error |
| `3` | `internal_consistency: pass`, `external_digest: absent` and `--require-external-digest` is set |

Always pass `--require-external-digest` in automated handoff pipelines so an unverified bundle without an out-of-band digest cannot silently pass as verified.
