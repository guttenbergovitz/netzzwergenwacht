+++
title = "Use it in CI"
description = "Quality gates, exit codes, waivers and report formats for pipelines."
weight = 2
+++

`nzw` asks no questions and reports its result in the exit code.

```bash
nzw check https://staging.example.com --fail-on high
```

**Always set a threshold.** Without one, any finding of severity low or higher fails the build.

## Exit codes

`0` passed, `1` failed, `2` could not do the job, `3` not enough evidence. Details are in [Exit codes](@/reference/exit-codes.md).

## Fail only on new findings

An application with many existing findings can be gated on change instead of a threshold:

```bash
nzw check https://staging.example.com -f json > current.json
nzw diff baseline.json current.json
```

The first command still exits with `1` on findings, so do not let it stop the step. `diff` exits with `1` on any new finding and with `2` when it cannot compare the two, so both reports must be of the same URL.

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

`if: always()` keeps the report when the gate fails. Use `-f github` instead to get workflow annotations in the log. [audit-example.yml](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/.github/workflows/audit-example.yml) is this job as a workflow you can run by hand.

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

The image runs as an unprivileged user. If the job cannot write `nzw.xml` or `.nzw/`, check the permissions of the runner's build directory.

## Reports

```bash
nzw scan https://staging.example.com --max-pages 50 --fail-on high -f sarif > nzw.sarif
nzw scan https://staging.example.com --max-pages 50 --fail-on high -f junit > nzw.xml
```

In `JUnit` output, findings that are waived or below `--fail-on` are emitted as `<skipped/>` rather than `<failure/>`, so the XML agrees with the policy gate exit code.

## Thresholds and waivers in a file

```toml
[policy]
fail_on_severity = "high"
max_critical = 0
max_high = 2

[[policy.waivers]]
rule_id = "sec.headers.csp"
reason = "Policy is being rolled out"
expires_at_unix_secs = 1830000000
```

```bash
nzw check https://staging.example.com --config nzw.toml
```

A waiver needs a reason and an end, and stops applying after it.

## Files left behind

`check` and `scan` record each run in `.nzw/evidence` in the working directory. `scan` takes `--evidence-dir` to put it elsewhere; `check` has no such option.
