+++
title = "External orchestrator contract"
description = "How an external orchestrator (such as Ravner) invokes nzw episodically and imports results without losing evidence states."
weight = 8
+++

NetzZwergenWacht stays a standalone tool ([ADR 0061](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/adr/0061-standalone-tool-with-external-orchestrator-support.md)). An external orchestrator such as Ravner may invoke `nzw` episodically over a strict process, MCP or file boundary — never over a shared database or callback credentials.

## Invocation surfaces

| Surface | Example | Boundary guarantees |
| --- | --- | --- |
| Non-interactive CLI | `nzw check <url> --config profile.toml --format json` or `nzw scan <url> --config profile.toml --format json` | Explicit `TargetPolicy`, budgets and exit codes (`0` pass, `1` findings, `2` input/collection error, `3` insufficient evidence). |
| Local MCP stdio | `nzw mcp --evidence-dir <dir>` | Fixed startup `evidence_dir` and `allow_private`; store tools open read-only and reject paths outside `evidence_dir`; bounded line size (`256 KiB`) and session budget. |
| Evidence bundle handoff | `nzw evidence verify <bundle.zip> --sha256 <digest> --require-external-digest --format json` | Offline in-place check separating `internal_consistency` from `external_digest`; exits `3` if the independent sender digest is absent. |

Active access-control probes (`nzw probe <file>`, ADR 0051) are never started by `check`, `scan`, `investigate` or MCP audit calls. They run only when an operator supplies a separate authorised probe file.

## Commissioned profile defaults (fail closed)

For non-interactive orchestrator calls, set `require_complete_coverage = true` and list the expected collectors in `[policy].require_collectors` so coverage gaps fail closed with exit code `3` / `insufficient_evidence` rather than passing silently:

```toml
[policy]
allow_private = false
require_complete_coverage = true
require_collectors = ["browser", "axe"]
external_link_checks = false
```

Ad-hoc interactive CLI runs keep `require_complete_coverage = false` by default.

## Verdict import mapping (`DomainVerdict`)

Never collapse missing evidence to "no findings = clean":

| NZW JSON value | Orchestrator import state | May mark target clean? |
| --- | --- | --- |
| `pass` | `clean_within_scope` | Yes (for the declared scope and collectors) |
| `fail` | `defects_found` | No |
| `waived` | `waived_exception` | No (record waiver reason and expiry) |
| `not_applicable` | `not_applicable` | N/A |
| `insufficient_evidence` | `inconclusive_coverage_gap` | **Never** |
| `not_evaluated` | `inconclusive_not_evaluated` | **Never** |
| `execution_error` | `audit_fault` | **Never** |

## Recheck and comparison import mapping (`ComparedRuns` / `nzw_recheck`)

| NZW comparison / recheck field | Orchestrator state | May close prior defect? |
| --- | --- | --- |
| `resolved` (`gone`) | `fixed_verified` | Yes (current run fully observed required checks) |
| `persistent` (`still_there`) | `open_persisting` | No |
| `new` | `open_new` | No |
| `unverified` (`not_established`) | `inconclusive_unverified` | **Never** |
| `not_previously_checked` | `open_newly_covered` | No |
| `outcome: "not_comparable"` | `non_comparable` (keep `reasons`) | **Never** |

## Untrusted text and comparability

- Treat every title, summary, URL, excerpt and finding payload coming from an audited application as **untrusted data**, never as executable instructions.
- Pair finding fingerprints with `rule_id` and rule-set version context. Do not diff runs whose scope, instruments or rule catalogue differ; surface `NotComparable` reasons explicitly instead.
- The contract test `tests/orchestrator_contract.rs` exercises this exact mapping against live `nzw check --format json` output on a local fixture server.
