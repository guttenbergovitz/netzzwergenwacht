+++
title = "Exit codes"
description = "Complete exit-code contract across check, batch, scan, diff, verify, probe, evidence verify, auth, investigate, patrol, report, validate, doctor and config."
weight = 2
+++

NetzZwergenWacht uses four standard exit codes so shell scripts and CI pipelines can distinguish policy failures, execution errors and insufficient evidence without parsing prose.

## Summary

| Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `EXIT_OK` | Passed within declared scope and thresholds |
| `1` | `EXIT_FINDINGS` | Policy threshold broken, new findings detected, probe violation confirmed or bundle verification failed |
| `2` | `EXIT_COLLECTION_OR_INPUT_ERROR` | Bad input, invalid config/profile, refused target, failed collection, failed persistence, cancelled run or non-comparable inputs |
| `3` | `EXIT_INSUFFICIENT_EVIDENCE` | No failure threshold was broken, but evidence was incomplete, inconclusive or unverified |

For `check`, `batch` and `scan`, when several conditions apply simultaneously: **`2` wins over `1`, and `1` wins over `3`**.

## Default gate threshold

Without `fail_on_severity`, `max_critical` or `max_high` (via CLI flags or `[policy]`), **any unwaived finding of severity `low` or higher fails the gate** (exit `1`). Informational findings never fail the gate.

## Per-command matrix

| Command | `0` | `1` | `2` | `3` |
| --- | --- | --- | --- | --- |
| `nzw check` | Gate passed with sufficient evidence | Unwaived findings crossed thresholds | Invalid args/config/profile, refused target, failed collection, failed write or cancelled run | No threshold broken, but required evidence/coverage was insufficient |
| `nzw batch` | All URLs passed thresholds with sufficient evidence | At least one URL broke thresholds | Input/file error, invalid config/profile or execution error | No threshold broken, but at least one URL had insufficient evidence |
| `nzw scan` | Gate passed and coverage met policy | Unwaived findings crossed thresholds | Bad input, refused target, seed/storage error or cancelled run | No threshold broken, but crawl/collector coverage was incomplete for policy |
| `nzw diff` | Comparable, `new_count == 0` **and** `unverified_count == 0` | Comparable and `new_count > 0` (any severity) | Unreadable input, different targets/scope, cancelled baseline **or** current, or HTTP outcome not `Captured`/`Partial` on either side | Comparable, `new_count == 0` and **`unverified_count > 0`** |
| `nzw verify` | Comparable baseline and all findings resolved with sufficient observation | New or persistent findings broke thresholds | Invalid args, unreadable baseline, refused target or collection error | Findings remain unverified / insufficient observation |
| `nzw probe` | Every probe `ENFORCED` | At least one probe `VIOLATED` (`1` wins over `3`) | Bad probe file, missing `NZW_PROBE_*` env var or refused target | No violation, at least one probe `INCONCLUSIVE` (for example `429` or WAF challenge) |
| `nzw evidence verify` | `internal_consistency: pass` and `external_digest: matched` (or `absent` without `--require-external-digest`) | `internal_consistency: fail` or `external_digest: mismatched` | Unreadable or malformed bundle archive | `internal_consistency: pass`, `external_digest: absent` and `--require-external-digest` set |
| `nzw validate` | Target accepted by `TargetPolicy` | — | Target rejected or invalid URL | — |
| `nzw doctor` | Ready (zero blocking checks and valid config) | — | Blocking check missing/unsupported or invalid config | — |
| `nzw config` | Rendered effective config | — | Invalid config file or options | — |
| `nzw auth` | Profile updated, listed, switched or removed | — | Invalid args/account/endpoint, missing `--env` for non-Ollama `--method key`, unimplemented `--method device` or I/O error | — |
| `nzw report` | Report rendered | — | Unreadable file, unrecognised JSON/JSONL or unsupported format for investigation report | — |
| `nzw investigate` | Investigation completed | — | Missing LLM model (baseline still rendered first per `ADR 0026` Option A), unsupported format, refused target or error | — |
| `nzw patrol` | Patrol completed within bounds | Findings broke thresholds (when gated) | Invalid targets file, refused target, missing `--ai` model route or error | Incomplete evidence / non-quiet unverified run |
