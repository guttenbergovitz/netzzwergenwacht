+++
title = "System guarantees"
description = "What NetzZwergenWacht guarantees today across measurement honesty, comparison symmetry, egress isolation, storage durability, credentials and agentic bounds — and where the explicit boundaries lie."
weight = 1
+++

NetzZwergenWacht treats every observation, verdict and exit code as an engineered contract. This page states what the current release (`0.5.0-alpha.1`) guarantees, how each guarantee is enforced in code and tests, and where explicit boundaries remain.

## Guarantee summary

| Area | Implemented guarantee | Enforcement mechanism |
| --- | --- | --- |
| Measurement honesty | Missing, skipped, failed or unavailable observations never collapse into `0`, `false` or `Passed` | `CollectorOutcome`, `Measurement<T>`, `DomainVerdict` and explicit `Unavailable` when `Soft404Baseline` is unconfirmed (`src/analysis/network.rs`). |
| Deterministic core | Audits, scans, diffs, verification, probes, bundle verification and MCP inspection run with zero API keys | No LLM crate calls inside `src/collection/`, `src/discovery/` or `src/analysis/`. |
| Symmetric comparison | `diff` and `verify` never treat skipped/unavailable/missing rules as `new` or `resolved` | `diff_reports` checks `evaluated_rules` (`Passed`/`Failed`) on both sides (`src/persistence.rs`); `nzw diff` rejects cancelled baselines / non-`Captured`/`Partial` HTTP (exit `2`) and exits `3` when `unverified_count > 0`. |
| Interface equivalence | Identical evidence and config produce identical findings and verdicts across library, CLI, MCP, TUI and desktop Workbench | Shared `application::LocalWorkbench` service guarded by `tests/interface_equivalence.rs` and `tests/shared_orchestration.rs`. |
| Atomic evidence writes | Immutable run tables commit atomically inside one `BEGIN CONCURRENT` transaction | `src/evidence_store/write.rs` keeps run tables atomic; warm-scan `page_validators` commit in bounded post-commit batches (`VALIDATOR_BATCH_SIZE = 256`). |
| Honest staged recovery | Interrupted scans reuse only fresh, complete, scope-matching pages and reject corrupt interior JSONL lines | `src/discovery/crawl.rs` enforces 24-hour TTL (`STAGED_PAGE_TTL_SECS = 86_400`), skips `PartiallyInvestigated` and `report: None`, deduplicates final URLs, uses unique `scan_run_id(&seed)` and never advances `checkpoint_progress` after failed flush; `src/evidence_store/cache.rs` tolerates only a corrupt trailing line. |
| Deadline governance | Persistence and crawl loops yield near `--audit-timeout-secs` | Yield points inside store writes verified by `large_persistence_stops_near_the_deadline`; `CrawlRun::drive` owns `crawl_deadline`. |
| Target validation & DNS pinning | Built-in HTTP/TLS refuse private/loopback/link-local targets under `PublicOnly` and pin validated IPs at dial time | `TargetPolicy` + dial-time pinning; `testssl.sh` pins `--ip` (`src/adapters/testssl.rs`); CDP `Fetch` guard blocks mapped/hex loopback and fails closed on DNS errors. |
| Subprocess isolation | Child instruments never inherit LLM API keys or arbitrary shell secrets | `apply_restricted_environment` runs `cmd.env_clear()`, populates `SUBPROCESS_ENV_ALLOW_LIST`, and preserves explicit overrides only for allow-listed keys (`src/adapters/mod.rs`). Process-group kills on timeout/future drop. |
| Secret hygiene | `auth-profiles.toml` (`0o600`), reports, logs, `doctor` and `Set-Cookie` never expose live credentials | `Set-Cookie` redacted to `name=<redacted>`, raw `http.body_text` omitted from persisted JSON, `nzw probe` restricts `value_env` to `NZW_PROBE_*`, `nzw auth` refuses plaintext keys on disk (`ADR 0064`), `tests/evidence_secret_redaction.rs`. |
| Agentic trust gates | Untrusted target content is nonce-framed; uncited hypotheses cannot pass; L3 specs require SHA-256 operator decision | 128-bit `NonceEnvelope` (`ADR 0052`), pure `evidence_gate` (`ADR 0053`), closed `AcquisitionRequest` + dual budgets (`ADR 0055`), SHA-256 `ApprovalSpec` (`ADR 0056`), offline feature-hash tool RAG (`ADR 0060`). |
| Compile-time safety | No `unsafe` code, no arbitrary panics/unwraps, no undocumented lint suppressions | `[workspace.lints]`: `unsafe_code = "forbid"`, `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `dbg_macro`, `clone_on_ref_ptr`, `allow_attributes` denied. |
| Doc & catalogue parity | Published CLI help, rule count, version, ADR statuses and operational headings stay synced with code | `tests/rule_catalogue.rs`, `tests/docs_consistency.rs` and `tests/operational_readiness.rs`. |

## Explicit boundaries and non-guarantees

- **No legal compliance guarantee:** automated accessibility checks detect a bounded subset of machine-detectable conditions. They are **not** proof of WCAG or European Accessibility Act (EAA) legal compliance.
- **No egress proxy for `axe-core` or Lighthouse subresources:** under `PublicOnly`, `axe` and Lighthouse validate the top-level target URL before spawn (and Lighthouse adds host-resolver blocks including `*.corp ~NOTFOUND` and disables background networking/WebRTC UDP), but neither routes subresources through a DNS-pinning egress proxy. Use OS/container egress firewalling when auditing hostile targets inside sensitive networks.
- **No OS keyring backend yet:** `nzw auth` (`ADR 0064`) enforces non-secret `auth-profiles.toml` today and refuses plaintext storage, but macOS Keychain / Linux Secret Service / Windows Credential Manager integration and optional RFC 8628 device flow are not yet implemented.
- **No live real-world precision/recall certificate:** published benchmarks cover controlled loopback fixtures (15 scenarios) and synthetic crawl trees (up to 10,000 pages), not real production websites.
- **No raw HTML retention in persisted JSON:** `http.body_text` is dropped before serialisation, so reloaded snapshots report body-dependent offline checks as `Unavailable` rather than empty passes.
- **No cross-file atomicity in staging cleanup or external orchestrators:** each run's database evidence commits atomically, while `page_validators` run in post-commit batches of `256` rows.
- **No guarantee against LLM prompt injection:** nonce framing (`ADR 0052`) and MCP's `untrusted` wrapper mark untrusted data clearly and track spoof attempts, but cannot make an external language model mathematically immune to prompt injection.
