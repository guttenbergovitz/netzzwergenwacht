# 0036. MCP server surface and boundaries

## Status

Accepted

## Context

NetzZwergenWacht exposes an internal 21-tool Evidence Query Engine for
`KommandantZwerg` and persists crawl runs, findings, pages, resources, and
graph results in a local Turso/SQLite `EvidenceStore`. External coding agents
(Claude Code, Cursor, Codex) increasingly drive fix-and-verify loops over the
Model Context Protocol (MCP). Without MCP access to both live bounded audits
and the retained `EvidenceStore`, external agents must re-crawl or parse large
human-oriented reports.

## Decision

`nzw mcp` exposes a line-delimited JSON-RPC 2.0 `stdio` server with strict
security and resource boundaries:

- **Fixed origin policy at startup**: `allow_private` is set once via
  `nzw mcp --allow-private` (default `false` / `TargetPolicy::PublicOnly`) and
  can never be escalated by tool arguments.
- **Live audit tools** (`nzw_validate_url`, `nzw_audit_url`, `nzw_scan_site`):
  obey `ExecutionBudget` and hard caps (`max_pages <= 50`, `max_depth <= 4`),
  returning compact `--format llm` summaries.
- **Offline `EvidenceStore` query tools** (`nzw_list_runs`,
  `nzw_query_findings`, `nzw_query_pages`, `nzw_query_resources`,
  `nzw_query_systemic_issues`, `nzw_query_graph_results`): read retained runs
  from `.nzw/evidence/evidence.db` (or an explicit `db_path` if it already
  exists), with bounded row limits (`limit` clamped to `1..=100`).
- **No secret exposure**: MCP tool responses contain only diagnostic findings,
  coverage, and redacted evidence references; API keys and credentials are
  never surfaced.

## Consequences

External coding agents can run bounded checks and query persisted crawl
evidence without re-fetching, while preserving ADR 0006 origin scope and
explicit `ExecutionBudget` bounds.
