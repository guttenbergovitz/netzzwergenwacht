# 0059. Exportable evidence manifest and offline verifier

## Status

Accepted

## Context

NZW positions its output as defensible technical evidence for QA, PM, PO and CTO stakeholders (Phase II product specification, ADR 0045 for Workbench export, ADR 0049 for Markdown export for an AI agent). Today exports render findings, verdicts, waivers and evidence excerpts into formats such as JSON, CSV, HTML, SARIF or Markdown. A recipient who receives one of those files — or a bundle of files — has no mechanical way to confirm that the bundled evidence excerpts and attachments were not edited after export, or whether the bundle matches the exact copy the sender produced.

External auditors and development teams need to verify a handoff without running NZW's full audit stack, accessing a database or contacting the audited target. At the same time, ADR 0051's probe privacy rule (no response bodies or credential values persisted for probes) and session-credential rules (ADR 0023) forbid "fixing" verification gaps by embedding raw secrets or unredacted authenticated bodies into export archives.

## Decision

1. **Self-describing evidence bundle format.** Add an exportable evidence bundle (a ZIP archive readable by standard tools, exported via CLI and Workbench export actions) containing:
   - `manifest.json`: format version (`1`), exporter version and rule-set/instrument metadata versions, creation timestamp (labelled as metadata, never treated as proof of authenticity on its own), run/snapshot identifiers, and an ordered `entries` list;
   - each entry carries `path` (relative, slash-separated, under `evidence/`), `media_type`, `byte_length` and lowercase hex `sha256` of the exact bytes stored in the archive;
   - bundled artefacts under `evidence/` hold only permitted retained material: rendered report JSON/Markdown/HTML, permitted `EvidenceSnapshot` serialisations or public-page excerpts, and probe metadata (`ProbeExchange` summary and `ProbeOutcome` records — never probe response bodies, marker strings or header secrets);
   - an index file links findings and hypotheses to the bundle `path`s and `EvidenceRef`s they cite, so a reviewer can follow report claims to specific files.
2. **Archive written atomically and verified before release.** Exports write to a temporary file in the destination directory, flush and `fsync`, verify the archive in place (internal check below plus CRC check of every entry) and only then rename into place. Any failed verification fails the whole export and leaves no partial bundle at the target path. Archive creation uses a minimal-dependency ZIP writer with `default-features = false` and a justification recorded under the dependency policy.
3. **Built-in offline verifier command.** Provide `nzw evidence verify <bundle.zip> [--sha256 <digest>]` (and a library function under `evidence_store` or `evidence` export module) that reads the archive in place **without extracting it** and requires no network, target access, database or configuration. It enforces strict resource bounds before reading deeply: maximum archive size, maximum entry count, maximum expanded bytes per entry and in total, maximum `manifest.json` size and JSON nesting depth; it rejects absolute paths, `..` segments, duplicate member names, non-regular file entries, symlinks and unexpected files outside the declared layout, refusing malformed inputs with exit code `2` on usage error and `1` on verification failure.
4. **Two questions answered separately and never conflated.** The verifier's JSON and text output reports:
   - `internal_consistency`: for every binding/index reference and every `entries` item, paths and IDs match, file lengths and SHA-256 match the bytes in the archive, and cited indices resolve (`pass` or `fail` with the named entry). A passing `internal_consistency` proves only internal self-consistency: a fully rebuilt archive with altered evidence and an updated manifest also passes this check;
   - `external_digest`: `matched`, `mismatched` or `absent`, comparing the SHA-256 of the whole bundle file against `--sha256` (a digest supplied by the sender over a separate trusted channel). Only `matched` establishes that the recipient holds the exact bytes the sender hashed; `absent` is printed prominently as "internal consistency only; no independent digest supplied", never as authenticity proof.
   - Exit codes: `0` only when `internal_consistency` is `pass` and `external_digest` is either `matched` or `absent` (an explicit flag `--require-external-digest` turns `absent` into exit `3` for strict pipelines), `1` on any consistency failure or digest `mismatched`, `2` for bad CLI usage or unreadable file. Output prints digests, paths and counts only — never response bodies, header values or secret strings.

## First slice

- Round-trip unit test builds a small bundle containing a public audit report, an evidence snapshot excerpt and a probe run summary; `nzw evidence verify` passes `internal_consistency` and reports `external_digest: matched` when given the bundle's SHA-256.
- Tamper tests: flipping one byte inside one `.json` entry (and recomputing ZIP CRCs) fails `internal_consistency` with the entry path named; editing an entry and regenerating a self-consistent manifest still fails the original `--sha256` (`mismatched`); a fresh bundle without `--sha256` reports `absent` and `--require-external-digest` exits `3`.
- Malformed archive tests cover `../` member names, duplicate names, nested-JSON depth bomb and declared entry size exceeding the cap, all exiting non-zero with no files written to disk.

## Consequences

- Customers, auditors and downstream coding agents can verify an evidence handoff on their own machine in milliseconds with a single binary and no database, while understanding honestly what consistency checks do and do not prove.
- Export bundles can become large when full snapshots are included; bounds and optional inclusion profiles (report-only vs report+snapshots) keep routine exports manageable, and shared snapshots are stored once in the archive rather than duplicated per finding.
- Verifying evidence integrity is distinct from re-validating rule correctness: the verifier proves byte integrity and linkage, never that a finding's measurement was sound or that a target has stayed unchanged since capture.

## Status history

- Promoted from `Proposed` to `Accepted` on 2026-12-30: `src/evidence_bundle.rs` (pure-Rust deterministic stored-ZIP writer/reader with zero new external crates, atomic export with pre-rename self-verification, strict probe privacy guard, bounds and traversal/duplicate/symlink/JSON-depth rejection) and `nzw evidence verify` (`src/cli/evidence.rs`, exit codes `0`/`1`/`2`/`3`) are implemented and tested (unit + CLI integration tests). Workbench export integration and `EvidenceStore` snapshot packagers remain follow-up work.
