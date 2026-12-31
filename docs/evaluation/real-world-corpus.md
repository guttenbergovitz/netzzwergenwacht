# Real-world audit corpus evaluation

Four authorised public websites (`site-A`–`site-D`; hostnames omitted from version control and Beads) were scanned with `nzw 0.5.0-alpha.1`, `SquirrelScan 0.0.199` (schema `1.32`) and `SiteOne Crawler 2.5.1.20260627` at `max_pages = 20, max_depth = 2` on macOS `27.0.1` arm64 (`8` CPUs).

> **Scope and honesty caveats:** This is a four-site observational corpus, not a statistically exhaustive benchmark. Tools run different rule sets, different `robots.txt` defaults (`SquirrelScan` quick preset ran with `respectRobots: false`, `render: "off"`, `cloudChecks: false`), and different browser stacks (`SiteOne` is HTTP-only; `SquirrelScan` requires cloud rendering; `nzw` runs local Chromium). Treat raw finding counts as noise indicators and compare clustered issues, runtime coverage honesty and verified defect classes instead.

## Corpus overview

| Label | Archetype | `nzw` HTTP wall / RSS | `SiteOne 2.5.1` wall | `nzw` Browser wall / RSS |
| --- | --- | --- | --- | --- |
| `site-A` | Multilingual service site | `2.08 s` / `36.0 MiB` (`11` OK / `9` failed pre-`daaf7d2`; `20/20` post-`daaf7d2`) | `6.12 s` | `8.63 s` / `220.4 MiB` (pre-`daaf7d2`; `8.69 s`, `20/20` at `6de2c88`) |
| `site-B` | Media-heavy portfolio | `10.37 s` / `39.0 MiB` | `21.63 s` | `55.33 s` / `215.1 MiB` |
| `site-C` | Large commercial site | `3.62 s` / `44.2 MiB` | `6.61 s` | `41.44 s` / `221.0 MiB` |
| `site-D` | Corporate service site | `7.24 s` / `43.4 MiB` | `10.30 s` | `55.93 s` / `227.5 MiB` |

On HTTP-only reconnaissance, `nzw` ran **1.4× to 2.9× faster** than `SiteOne Crawler 2.5.1` across all four sites while respecting `robots.txt` and persisting evidence to Turso.

## Coverage honesty and unique signal quality

| Label | `nzw` Browser pages (`failed`) | `nzw` checks (`pass / fail / skip / unavailable`) | `nzw` raw findings → unique rules / systemic clusters | `nzw` runtime-only rules caught locally | `SquirrelScan 0.0.199` (`overall`, `skipped`) | `SiteOne 2.5.1` (`overall`, `performance`) |
| --- | --- | --- | --- | --- | --- | --- |
| `site-A` | `20` (`0`, post-`d880ff6`) | `2,571 / 308 / 1,677 / 285` | `311` → `23` / `21` | `browser.console.errors`, `browser.js.uncaught_exception` | `48` (`F`), `skipped=0` | `8.2 / 10` (`10.0`) |
| `site-B` | `16` (`0`, `dc0c112`) | `3,077 / 421 / 486 / 32` | `469` → `40` / `38` | `a11y.behavioural.obscured_focus`, `perf.runtime.long_animation_frames`, `vis.rendered.aspect_ratio_distortion`, `vis.rendered.oversized_images` | `57` (`F`), `skipped=0` | `8.8 / 10` (`10.0`) |
| `site-C` | `20` (`0`, `dc0c112`) | `3,484 / 791 / 777 / 40` | `831` → `61` / `59` | `a11y.behavioural.obscured_focus`, `browser.interaction.occluded_primary_controls`, `browser.network.failed_requests`, `browser.network.third_party_failures`, `browser.runtime.excessive_subresources`, `perf.runtime.long_animation_frames`, `vis.rendered.above_fold_lazy_lcp`, `vis.rendered.aspect_ratio_distortion`, `vis.rendered.hidden_downloaded_images` | `48` (`F`), `skipped=0` | `7.8 / 10` (`10.0`) |
| `site-D` | `20` (`0`, `dc0c112`) | `2,377 / 468 / 1,711 / 285` | `527` → `39` / `35` | `browser.network.failed_requests` (`1` rendered page; `19 × 15 = 285` checks marked `Unavailable` on unrendered adaptive pages) | `50` (`F`), `skipped=0` | `9.0 / 10` (`10.0`) |

## Key engineering findings turned into fixes

1. **Real-world panic found and fixed (`daaf7d2`, `netzzwergenwacht-cmm.9`):** `site-A` exposed a UTF-8 byte-slice panic in `src/analysis/content.rs:618` (`check_stale_copyright`) crashing `9` of `20` crawl workers. Fixed with `str::floor_char_boundary` plus a regression test; `site-A` moved from `11 analysed / 9 failed` to `20 analysed / 0 failed`.
2. **Two real-world false positives eliminated (`d880ff6`, `netzzwergenwacht-cmm.10`):**
   - `stuck_loading_state` flagged determinate `[role="progressbar"]` elements carrying numeric `aria-valuenow`. Ignored in `src/adapters/cdp_harness.js`; cleared false positive on `site-A`.
   - `a11y.forms.labels` flagged `aria-hidden="true"` + negative `tabindex` honeypot fields. Skipped via `is_non_focusable_aria_hidden` in `src/analysis/document.rs` with regression test; reduced contact-page noise from `15` to `13`.
3. **Raw finding inflation mitigated (`cmm.8`):** informational inventory entries (`str.tech.inventory` fired `48` times on `site-B` and `38` times on `site-D`) inflate raw counts sharply. `ScanReport::finding_cluster_summary` now promotes `Unique issues: X (from Y raw finding(s))` in CLI/Markdown summaries.
4. **Honest unobservable runtime state:** on `site-D` (`dc0c112`), `--strategy adaptive` rendered `1` representative page (catching `browser.network.failed_requests`) while leaving `19` pages HTTP-only. `nzw` marked the **`15` browser-dependent checks on each of those `19` unrendered pages as `Unavailable` (`19 × 15 = 285`)** rather than fabricating passing checks. By contrast, `SiteOne` awarded `10.0/10 Performance` and `9.0/10 Overall`, and `SquirrelScan` reported `skipped = 0` despite running with `render: "off"`.

## Cross-tool defect agreement (exact rule-ID check)

Verified directly against full rule IDs in each tool's JSON output (not substring guesses):

| Defect class | `site-A` (`nzw` / `SQ` / `SO`) | `site-B` (`nzw` / `SQ` / `SO`) | `site-C` (`nzw` / `SQ` / `SO`) | `site-D` (`nzw` / `SQ` / `SO`) | Notes |
| --- | --- | --- | --- | --- | --- |
| Missing `CSP` (`sec.headers.csp`) | `Y / Y / Y` | `Y / Y / Y` | `Y / Y / Y` | `Y / Y / Y` | 100% agreement across all 3 tools and 4 sites |
| Missing `HSTS` (`sec.headers.hsts`) | `Y / Y / —` | `— / — / —` | `— / — / —` | `— / — / —` | On `site-B`–`D`, SquirrelScan flagged `hsts-preload` only (HSTS present) |
| Accessible name (`a11y.interactive.accessible_name`) | `Y / Y / Y` | `— / — / —` | `Y / Y / Y` | `Y / Y / Y` | Exact agreement across all 3 tools |
| Form labels (`a11y.forms.labels`) | `Y / Y / Y` | `Y / Y / Y` | `— / — / —` | `— / — / —` | Exact agreement across all 3 tools |
| Missing `<html lang>` (`a11y.doc.lang`) | `— / — / —` | `Y / Y / Y` | `— / — / —` | `— / — / —` | Exact agreement across all 3 tools |
| Iframe title (`a11y.iframes.title`) | `— / — / —` | `Y / Y / —` | `— / — / —` | `— / — / —` | Matches SquirrelScan `a11y/frame-title` |
| Version disclosure (`sec.headers.version_disclosure`) | `— / — / —` | `— / — / —` | `Y / Y / —` | `— / — / —` | Matches SquirrelScan `security/version-disclosure` |
| Local Chromium runtime/behavioural defects | `Y / — / —` | `Y / — / —` | `Y / — / —` | `Y / — / —` | `nzw` only (`render: "off"` / HTTP-only baselines) |
| Skipped heading levels (`str.headings.hierarchy`) | `— / — / —` | `Y / Y / Y` | `Y / Y / Y` | `Y / Y / —` | Exact agreement with SquirrelScan `a11y/heading-order` (classified under `StrukturZwerg`) |
| Duplicate IDs (`str.doc.duplicate_ids`) | `— / — / —` | `— / — / —` | `— / Y / Y` | `Y / — / Y` | Caught on `site-D`; `site-C` had `a11y/duplicate-id-aria` in SquirrelScan |

## Limitations and next validation step

- Live `d66b68e` re-scan of `site-D` confirmed `ScanReport.browser_sampling` (`9e9b607`) is now populated in JSON/text/Markdown: `representative_sampled = 2`, `anomaly_sampled = 1`, `not_deeply_inspected = 17`, `budget_exhausted = false`.
- All four sites (`site-A` at `6de2c88`, `site-B`–`site-D` at `dc0c112`) completed with `0` failed URLs and `0` `stuck_loading_state` false positives. Shifts between initial and `dc0c112` runs on `site-B` (`474 → 469` raw) and `site-C` (`841 → 831` raw) were live runtime/timing variance (`perf.*`, `sec.privacy.*`, `browser.network.*`), not changes in `a11y.forms.labels`.
- Raw JSON artefacts remain local and gitignored under `target/benchmark/real-world/`.
- Formal human-labelled ground-truth precision/recall scoring across all four sites (plus expanding to `5–10` sites including a client-rendered SPA) remains follow-up work.
