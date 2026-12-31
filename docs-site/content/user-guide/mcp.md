+++
title = "MCP for agents"
description = "Give coding agents structured run context, grouped issues, evidence excerpts and honest nzw_recheck verification over stdio MCP."
weight = 6
+++

`nzw mcp` runs a Model Context Protocol (MCP) JSON-RPC 2.0 server over standard input and output. It reads and writes through the same `application::LocalWorkbench` service as the CLI and workbenches (`ADR 0050`).

## Starting the server

```bash
nzw mcp --evidence-dir .nzw/evidence
```

Add `--allow-private` only when the agent must audit a local development server:

```bash
nzw mcp --evidence-dir .nzw/evidence --allow-private
```

Both `--evidence-dir` and `--allow-private` are fixed at startup; **no tool call can widen them**. Store-reading tools open the evidence store read-only and reject paths outside `evidence_dir`.

## Example client configuration

```json
{
  "mcpServers": {
    "netzzwergenwacht": {
      "command": "nzw",
      "args": ["mcp", "--evidence-dir", ".nzw/evidence"]
    }
  }
}
```

## Workbench-backed agent tools (`ADR 0050`)

| Tool | What it returns |
| --- | --- |
| `nzw_run_context` | Markdown map of a run: how to read it, summary, coverage gaps, quality domains and problems grouped by rule |
| `nzw_issues` | Problems grouped by rule, worst first, with example pages, engine recommendation, filters and cursor paging |
| `nzw_finding` | One rule on one page in full: evidence, source excerpt with line/column and any waiver |
| `nzw_recheck` | Re-audits up to 10 named pages and classifies each prior problem honestly (see states below) |
| `nzw_compare` | `new`, `resolved`, `persistent`, `unverified` and `not_previously_checked` deltas between two runs of one site |

### `nzw_recheck` states

| State | Meaning |
| --- | --- |
| `gone` | The current audit fully observed the page and required check, and the defect is absent |
| `still_there` | The defect is still observed |
| `new` | A defect appeared that was not present before |
| `not_established` | The audit could not confirm either way (timeout, skipped check, unavailable collector or partial load) |

A finding is **never** labelled `gone` when the recheck failed to observe the page completely.

## Additional legacy tools

The server also retains lower-level tools from `ADR 0036`:

- `nzw_validate_url` — checks a target against `TargetPolicy` without fetching.
- `nzw_audit_url` — runs a single-page audit (honouring startup `--allow-private`).
- `nzw_scan_site` — runs a bounded same-origin scan (honouring startup `--allow-private`).
- `nzw_list_runs`, `nzw_query_findings`, `nzw_query_pages`, `nzw_query_resources`, `nzw_query_systemic_issues`, `nzw_query_graph_results`, `nzw_list_lifecycles`, `nzw_list_screenshots`, `nzw_diff_screenshots` — direct read-only queries against `evidence_dir` (`nzw_list_lifecycles` returns persisted `ADR 0066` finding lifecycle records and immutable transition history; `nzw_list_screenshots` and `nzw_diff_screenshots` return content-addressed screenshot metadata, SHA-256 digests, `byte_delta` and pixel-level `VisualPixelDiff` metrics — `dimensions_changed`, `compared_pixels`, `changed_pixels`, `changed_ratio_bps`, `changed_bbox` — without raw PNG bytes).
- `nzw_claim_finding` — confined write tool recording `ADR 0066` finding lifecycle claims (`open`, `claimed`, `fixed_pending_verification`, `waived`) with `#[serde(deny_unknown_fields)]` validation; always refuses direct transitions to `verified` or `regressed` (closure requires engine re-verification).

## Resources and prompts

- **Resources:** `nzw://run/{run}/context` and `nzw://run/{run}/issue/{rule}`.
- **Prompts:** `explain-run` and `fix-run`.

## Security boundaries and limits

- **Bounded transport:** line size is capped (`256 KiB`) and operations run under an explicit session budget.
- **No active probes:** `nzw mcp` never runs `nzw probe` cross-identity access-control tests.
- **Untrusted data labelling:** text originating from an audited application (titles, URLs, excerpts, headers) is returned inside an `untrusted` object. That labels it clearly as data; it **does not** by itself stop an LLM from following prompt-injection text inside that data.
- **No external credentials required:** MCP inspection and deterministic audits run with zero LLM API keys.
