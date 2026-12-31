# 0067. Optional source-repository correlation adapter

## Status

Proposed

## Context

`NetzZwergenWacht` is intentionally an external, black-box web quality and reliability auditing engine: deterministic collection, analysis and verification run with zero access to application source code. That independence is a core strength when auditing third-party deliveries, staging environments or live production apps where source access is unavailable or undesirable.

At the same time, tools like `ARTEX` (`0.7.3`, AGPL-3.0) demonstrate real diagnostic value when findings can be correlated with repository code (routes, handlers, templates, security middleware, config headers), and `SquirrelScan` achieves fast remediation indirectly by letting an external coding agent map findings to source files. Keeping source correlation completely out of NZW's architecture would cede ground on root-cause speed and developer experience.

We therefore need an explicit architecture boundary that **includes source-code correlation in scope** without weakening NZW's independent black-box core, deterministic guarantees or MIT licence hygiene.

## Decision

Introduce an **optional, read-only source-repository correlation adapter** as a distinct post-analysis stage outside the core deterministic collectors and analysers:

1. **Strict black-box core preserved.**
   - `nzw check`, `nzw scan`, `nzw verify`, `nzw patrol` and core `nzw investigate` require zero repository path, zero Git access and zero build toolchains.
   - Core verdicts (`Pass`, `Fail`, `InsufficientEvidence`) and deterministic rule evaluation never change based on whether source correlation ran.
2. **Opt-in, read-only correlation adapter.**
   - Triggered explicitly (for example via a dedicated flag/subcommand or MCP request passing an authorised local repository root).
   - Strictly read-only: never modifies files, executes repository build scripts, runs arbitrary hooks/commands, or installs packages.
   - Bounded by explicit `ExecutionBudget` limits (file count, byte cap, max depth, timeout, ignore lists) and symlink-escape protection (canonical path must stay inside the authorised repository root).
   - Secret-safe: skips credential files by default (`.env*`, private keys, tokens) and redacts matched snippets before persisting or sending to any optional LLM.
3. **Explicit provenance and confidence separation.**
   - Correlation produces `SourceCorrelation` records attached alongside (never inside) external `EvidenceRef`s, carrying:
     - `repo_commit` (when Git HEAD is cleanly readable),
     - `path` (repo-relative, canonicalised), optional `line_start`/`line_end` and `symbol_or_selector`,
     - `method`: `static_route_match | template_marker_match | header_config_match | asset_hash_match | agent_assisted_hypothesis`,
     - `confidence`: `exact_match | heuristic_candidate | unmapped`,
     - `unverified_by_runtime`: explicit boolean/note preventing code presence from being presented as proof of runtime behaviour.
   - External observations always remain authoritative over static code assumptions ("code suggests a header exists" never overrides an observed HTTP response missing that header).
4. **Integration with ADRs 0065 and 0066.**
   - Correlated locations may link to `AssetGraph` nodes (`route_pattern`, `endpoint`, `template_cluster`) and populate the optional `source_correlations` field of `RemediationHandoff` (ADR 0066), accelerating targeted batch fixes for coding agents and human developers.
5. **Clean-room MIT design.**
   - Original Rust implementation using safe filesystem traversal and targeted static parsers; zero code copied from `ARTEX` (`AGPL-3.0`).

## First slice

- Pure domain contract (`SourceCorrelation`, `CorrelationMethod`, `CorrelationConfidence`, symlink-safe bounded file walker) with unit tests verifying path-escape refusal, `.env`/secret skipping and byte/file budget enforcement.
- Deterministic first-pass matchers requiring zero LLM: security/cache header config references, route/path declarations for common frameworks, template/HTML marker matching, and static asset filename/hash matching.
- Projection into `RemediationHandoff::source_correlations` (ADR 0066) keeping external verdicts and `EvidenceRef`s untouched.

## Consequences

- Keeps NZW's core promise of independent external assurance intact while giving developers and coding agents faster root-cause mapping when a repository is explicitly provided.
- Avoids false confidence from static analysis alone: runtime observation always wins, and heuristic matches are labelled honestly.
- Adds a bounded local-filesystem attack surface (symlink escapes, huge monorepos, accidental secret snippets), which must be guarded by strict path containment, ignore rules and redaction tests.

## Status history

- 2026-12-31: Proposed under epic `netzzwergenwacht-cmm` (tracked in `netzzwergenwacht-cmm.4`), ensuring source-code correlation remains in scope without compromising NZW's black-box core or MIT licence hygiene.
