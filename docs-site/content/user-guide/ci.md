+++
title = "Use it in CI"
description = "Quality gates, exit codes, regression-only diffs, GitHub Actions, GitLab CI, SARIF/JUnit, waivers and commissioned fail-closed profiles."
weight = 2
+++

`nzw` asks no interactive questions and reports its verdict directly through the exit code.

```bash
nzw check https://staging.example.com --fail-on high
```

**Always set a threshold.** Without `fail_on_severity`, `max_critical` or `max_high`, any unwaived finding of severity `low` or higher fails the build (exit `1`). Informational findings never fail the gate.

## Exit codes in pipelines

| Code | Meaning | Typical CI action |
| --- | --- | --- |
| `0` | Passed (or no new findings and no unverified deltas in `diff`) | Continue pipeline |
| `1` | Policy threshold broken (or new findings in `diff`, or violation in `probe`) | Fail build; inspect report artefact |
| `2` | Bad input, refused target, failed collection, failed write, cancelled run or non-comparable `diff` | Fail build as execution error |
| `3` | No threshold broken, but evidence was insufficient (or `unverified_count > 0` in `diff`) | Treat as inconclusive — do **not** treat as green |

When several conditions apply in `check` or `scan`, `2` wins over `1`, and `1` wins over `3`. Full per-command details are in [Exit codes](@/reference/exit-codes.md).

## Fail only on new findings

An application with pre-existing findings can gate on regressions instead of absolute thresholds:

```bash
nzw check https://staging.example.com -f json -o current.json || true
nzw diff baseline.json current.json
```

`nzw diff` exits:

- `0` only when both runs are comparable, `new_count == 0` **and** `unverified_count == 0`;
- `1` when `new_count > 0` (regardless of severity);
- `2` when baseline or current cannot be compared (different URLs/scope, cancelled run, or HTTP outcome not `Captured`/`Partial`);
- `3` when `new_count == 0` but `unverified_count > 0` (skipped, unavailable or missing rule on either side).

When upgrading `nzw` across a rule split (for example the `0.5.0-alpha.1` split of `such.meta.title_length` from `such.meta.title`, `CACHE_RULES_VERSION = 3`), regenerate your baseline so the renamed check does not surface as `resolved` + `new` / `unverified`.

## Commissioned fail-closed profile

For automated release gates where missing browser or `axe` observations must never read as clean, set `require_complete_coverage = true`:

```toml
[policy]
allow_private = false
fail_on_severity = "high"
require_complete_coverage = true
require_collectors = ["browser", "axe"]
external_link_checks = false
```

## GitHub Actions

```yaml
jobs:
  web-quality:
    runs-on: ubuntu-latest
    steps:
      - name: Audit staging
        run: >
          docker run --rm guttenbergovitz/netzzwergenwacht:main-slim
          check https://staging.example.com --fail-on high -f sarif > nzw.sarif
      - name: Keep the report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: nzw-report
          path: nzw.sarif
```

- Use `if: always()` so the report artefact is uploaded even when the gate fails (`1`, `2` or `3`).
- Use `-f github` to emit workflow log annotations directly.
- For browser-backed audits in Docker, switch to `guttenbergovitz/netzzwergenwacht:main` and pass `--shm-size=1gb`. Keep the Chromium sandbox enabled (`NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=0`) unless you have confirmed the runner blocks sandboxing and accepted the weaker isolation.
- See [audit-example.yml](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/.github/workflows/audit-example.yml) for a ready-to-run manual workflow.

## GitLab CI

This example has not been run on a GitLab runner.

```yaml
web-quality:
  image:
    name: guttenbergovitz/netzzwergenwacht:main-slim
    entrypoint: [""]
  script:
    - nzw check https://staging.example.com --fail-on high -f junit > nzw.xml
  artifacts:
    when: always
    reports:
      junit: nzw.xml
```

The container image runs as an unprivileged user. If the job cannot write `nzw.xml` or `.nzw/`, verify directory permissions on the runner workspace.

## Output formats for CI

```bash
nzw scan https://staging.example.com --max-pages 50 --fail-on high -f sarif > nzw.sarif
nzw scan https://staging.example.com --max-pages 50 --fail-on high -f junit > nzw.xml
```

In `JUnit` output, findings that are waived or below `--fail-on` are emitted as `<skipped/>` rather than `<failure/>`, so test-report status matches the CLI exit code.

## Thresholds and waivers in TOML

```toml
[policy]
fail_on_severity = "high"
max_critical = 0
max_high = 2

[[policy.waivers]]
rule_id = "sec.headers.csp"
reason = "Content Security Policy is being rolled out"
expires_at_unix_secs = 1830000000
```

```bash
nzw check https://staging.example.com --config nzw.toml
```

Every waiver requires a `reason` and an expiry timestamp (`expires_at_unix_secs`). Expired waivers stop applying automatically.

## Files left behind

`check` and `scan` record runs in `.nzw/evidence` inside the current working directory. `scan` accepts `--evidence-dir` to place the store elsewhere (for example in a runner cache directory); `check` always writes to `.nzw/evidence` relative to the working directory.
