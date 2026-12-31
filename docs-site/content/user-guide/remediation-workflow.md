+++
title = "Remediation and verification workflow"
description = "End-to-end acceptance loop from deterministic audit and handoff batches through independent verification, finding lifecycle persistence and visual screenshot diffs."
weight = 6
+++

NetzZwergenWacht covers the full loop between **external audit**, **fix handoff** and
**independent acceptance verification**:

```text
nzw scan / check (323 rules)
  -> systemic component batches
  -> remediation handoff (--format handoff [--source-repo <PATH>])
  -> external fix (agency or coding agent)
  -> nzw verify --baseline <REPORT> <URL> [--rule <ID>] [--baseline-run-id <ID> --current-run-id <ID>]
  -> apply_verification_outcome -> finding_lifecycle + VisualPixelDiff
  -> HTML / Markdown / text sign-off report
```

## 1. Run the baseline audit and capture screenshots

Run a bounded audit and keep the report JSONL/JSON as the verification baseline. Capture PNG
screenshots into `.nzw/evidence` if you also want pixel-level visual regression evidence:

```bash
# Site-wide baseline scan (records evidence in .nzw/evidence)
nzw scan https://example.org --strategy adaptive --max-pages 20 --format json -o baseline.json

# Optional: retain viewport and full-page PNGs for baseline run
nzw evidence screenshots capture --run-id run-before --full-page https://example.org
```

## 2. Export remediation handoff batches

Instead of handing an engineer hundreds of duplicate findings, emit grouped component batches
with reproduction summaries, evidence stamps and executable verification commands:

```bash
nzw scan https://example.org --format handoff -o handoff.json

# Optional read-only source repository correlation (always marked unverified_by_runtime: true)
nzw check https://example.org --format handoff --source-repo /path/to/repo -o handoff.json
```

Each handoff item and batch includes an executable `nzw verify` command:

```text
nzw verify --baseline <BASELINE_REPORT> https://example.org --rule sec.headers.csp
```

Source-repository matches are **heuristic pointers only** (`unverified_by_runtime: true`). Runtime
and HTTP observations remain the authority for verification.

## 3. Track claims via CLI or MCP (optional)

An agency or coding agent using MCP (`nzw mcp`) can record work-in-progress claims with
`nzw_claim_finding` (`open`, `claimed`, `fixed_pending_verification`, `waived`). Direct transitions
to `verified` or `regressed` are always refused: only the deterministic verification engine may
close or reopen a finding after re-checking the application.

Inspect persisted lifecycle history at any time with `nzw_list_lifecycles`.

## 4. Verify independently and generate the sign-off report

After deployment, re-check the target against the baseline report. Optionally narrow verification
to one rule with `--rule` and attach pixel-level screenshot diffs with `--baseline-run-id` and
`--current-run-id`:

```bash
# Capture post-fix screenshots for visual comparison
nzw evidence screenshots capture --run-id run-after --full-page https://example.org

# Verify fixes, persist lifecycle outcomes and render a single HTML sign-off document.
# When two screenshot runs exist for the target URL, the latest pair is attached automatically
# (pass --baseline-run-id / --current-run-id to override).
nzw verify \
  --baseline baseline.json \
  https://example.org \
  --format html \
  -o sign-off.html

# Verify a single handoff rule in CI
nzw verify --baseline baseline.json https://example.org --rule sec.headers.csp --format text
```

## How lifecycle transitions behave

`nzw verify` passes every compared finding through `remediation::apply_verification_outcome` and
persists the immutable transition history in `EvidenceStore` (`finding_lifecycle`, `MIGRATION_V15`):

| Verification verdict | Resulting lifecycle state | Meaning |
| --- | --- | --- |
| `Gone` | `verified` | Rule ran cleanly and the finding is no longer reproduced |
| `Reproduced` (never verified) | `open` | Defect is still present |
| `Reproduced` (previously verified) | `regressed` | Defect returned after an earlier `verified` entry (history preserved) |
| `NotEstablished` | `unverified` | Rule was skipped, unavailable or lacked coverage — **never** treated as fixed |

## Visual screenshot diff metrics

When `--baseline-run-id` and `--current-run-id` are supplied (or via
`nzw evidence screenshots diff` / MCP `nzw_diff_screenshots`), NetzZwergenWacht decodes both stored
PNG blobs with pure-Rust `png = "0.18.1"` and attaches `VisualPixelDiff`:

- `dimensions_changed`: whether viewport/capture width or height changed,
- `compared_pixels` and `changed_pixels`: compared over `max(w1, w2) × max(h1, h2)` with a
  per-channel RGBA noise threshold of `4`,
- `changed_ratio_bps`: percentage in basis points (`0..=10_000`, e.g. `125` = `1.25%`),
- `changed_bbox`: `[x, y, width, height]` enclosing all differing pixels.

If a PNG cannot be decoded or exceeds `4096 × 4096` pixels, `pixel_diff` is reported as `None`
(`unavailable`) rather than coercing to `0%`. Raw PNG bytes and base64 strings are never placed in
model or MCP tool context.

## Unified HTML sign-off report

The HTML output of `nzw verify` combines:

- **Regression summary cards** (`New`, `Reintroduced`, `Worsened`, `Persisting`, `Resolved`,
  `Unverified`),
- **Finding Lifecycle Sign-off** (`Verified`, `Regressed`, `Open`, `Unverified`, version,
  transition count and `Prior Verified`),
- **Visual Screenshot Diff** (changed pixel percentage, dimensions, bounding box and `byte_delta`).

Automated checks and pixel diffs provide objective acceptance evidence, not legal WCAG or EU
Accessibility Act compliance claims.
