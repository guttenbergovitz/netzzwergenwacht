+++
title = "Errors"
description = "Common CLI and runtime error messages, exit codes, causes and remediation."
weight = 4
+++

NetzZwergenWacht reports errors explicitly on standard error and exits with `2` (`EXIT_COLLECTION_OR_INPUT_ERROR`) when a command cannot complete honestly. Never treat exit `2` or `3` as a passing audit.

## Configuration and profile errors

| Message / condition | Exit code | Meaning and action |
| --- | --- | --- |
| `invalid quality profile` | `2` | The path passed to `--profile` is missing, unreadable or invalid TOML. Fix the file; no network request was sent. |
| `embedder.base_url` validation error | `2` | Configured `[embedder]` URL is malformed or points to a public hosted endpoint. Only loopback `http://` (or `https://` loopback) is allowed (`ADR 0060`). |
| `embedder.model` validation error | `2` | `embedder.base_url` is set without a non-empty `embedder.model`. |
| `config_error` in `nzw doctor` | `2` | An explicit `--config` path is missing or fails schema/validation checks. Fix the reported field name. |

## Target validation and SSRF errors

| Message / condition | Exit code | Meaning and action |
| --- | --- | --- |
| Non-`http`/`https` scheme | `2` | Only `http://` and `https://` URLs are accepted. |
| Loopback / private / link-local IP rejected | `2` | Default `TargetPolicy::PublicOnly` blocks internal ranges. Pass `--allow-private` only for trusted local/staging targets. |
| DNS resolution failed | `2` | Hostname could not be resolved before connecting. Check DNS and connectivity. |

## Comparison (`nzw diff`) errors

| Message / condition | Exit code | Meaning and action |
| --- | --- | --- |
| `not compared: the baseline audit did not collect the target` | `2` | Baseline HTTP outcome was not `Captured` or `Partial`. Re-capture a valid baseline. |
| `not compared: the current audit did not collect the target` | `2` | Current HTTP outcome was not `Captured` or `Partial`. |
| `not compared: the baseline audit was cancelled and is partial` | `2` | Cancelled baselines cannot establish a complete comparison. |
| `not compared: the current audit was cancelled and is partial` | `2` | Cancelled current audits cannot verify resolved or missing findings. |
| Different URLs / scope (`not_comparable_reason`) | `2` | Baseline and current describe different targets or incompatible crawl scopes. |
| `unverified_count > 0` (with `new_count == 0`) | `3` | Some findings had rules skipped, unavailable or missing on one side, or pages missing from the current crawl. Re-run with matching instruments. |

## Collection, recovery and persistence errors

| Condition | Exit code | Meaning and action |
| --- | --- | --- |
| Corrupt interior JSONL line in `.staging/` | `2` | Only a torn **trailing** line (mid-write `SIGKILL`) is tolerated during staged recovery. Delete the corrupt staging file and run a fresh scan. |
| `store_error` after persistence timeout | `2` | Evidence write hit the deadline before committing. The run is **not** marked complete. Increase `--audit-timeout-secs` or reduce `--max-pages`. |
| `CollectorOutcome::Unavailable` (missing binary) | `3` (if required) | Binary (`chromium`, `node`, `axe`, `lighthouse`, `vnu`, `testssl.sh`) not found. Check `nzw doctor`. |
| `CollectorOutcome::Failed` (crash / bad JSON) | `2` or `3` | External instrument exited abnormally or emitted malformed output; never coerced to `0` findings. |
| Unconfirmed `Soft404Baseline` | n/a (`Unavailable`) | `netz.http.soft_error` emits `Unavailable`, never `Passed`, when the origin soft-404 probe cannot be confirmed. |

## LLM authentication and investigation errors

| Message / condition | Exit code | Meaning and action |
| --- | --- | --- |
| `agentic investigation not completed` | `2` | No LLM model is configured for `nzw investigate`. The deterministic baseline is still collected, retained and rendered first (`ADR 0026` Option A). |
| Device flow unavailable (`--method device`) | `2` | Optional RFC 8628 device flow is not yet implemented (`ADR 0064`). Use `--method key --env <VAR>` or `--method command`. |
| Keyring unavailable / missing `--env` | `2` | OS keyring persistence is planned (`ADR 0064`); `nzw auth login --method key` refuses to store plaintext secrets on disk. Supply `--env <VAR>` or use Ollama. |
| `OPENCODE_API_KEY` / `NZW_LLM_API_KEY` not set | `2` | Required credential env var is empty or unset. Export it or switch to a configured profile. |

## Access-control probes (`nzw probe`) errors

| Condition | Exit code | Meaning and action |
| --- | --- | --- |
| `value_env` does not start with `NZW_PROBE_` | `2` | Safety guard prevents probe files from reading arbitrary shell secrets. Rename the variable to `NZW_PROBE_*`. |
| Plain `http://` origin on public host | `2` | Plain HTTP probe origins are allowed only for loopback/private targets with `--allow-private`. |
| `rate_limited` or `challenge_observed` | `3` | Origin returned `429` or WAF/browser challenge; probing stopped and reported `INCONCLUSIVE`, never `ENFORCED`. |

## Evidence bundle (`nzw evidence verify`) errors

| Condition | Exit code | Meaning and action |
| --- | --- | --- |
| Malformed archive / unreadable path | `2` | Bundle could not be opened or parsed safely within `VerifyLimits`. |
| `internal_consistency: fail` or `external_digest: mismatched` | `1` | Tampered, truncated or mismatched bundle. Do not import it. |
| `external_digest: absent` with `--require-external-digest` | `3` | Internal hashes passed, but no independent `--sha256` digest was supplied. |

## Report rendering (`nzw report`) errors

| Condition | Exit code | Meaning and action |
| --- | --- | --- |
| Unsupported format for investigation report | `2` | Use `json`, `markdown`, `llm` or `html` for investigation reports (`sarif`, `junit`, `github`, `sitemap`, `llms` are audit formats only). |
| Failed to parse as Patrol, Investigation or Audit report | `2` | File is truncated or not a valid NZW JSON/JSONL artefact. |
