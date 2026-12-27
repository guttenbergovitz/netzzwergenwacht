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

## GitHub Actions

```yaml
jobs:
  web-quality:
    runs-on: ubuntu-latest
    steps:
      - name: Audit staging
        run: >
          docker run --rm guttenbergovitz/netzzwergenwacht:main-slim
          check https://staging.example.com --fail-on high -f github
```

`-f github` prints workflow annotations.

## Reports

```bash
nzw scan https://staging.example.com --max-pages 50 --fail-on high -f sarif > nzw.sarif
nzw scan https://staging.example.com --max-pages 50 --fail-on high -f junit > nzw.xml
```

The JUnit report lists findings as failures whatever `--fail-on` says. A pipeline that reads the file can show red while the command exits with `0`.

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
