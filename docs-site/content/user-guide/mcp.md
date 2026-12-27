+++
title = "MCP for agents"
description = "Give a coding agent the findings of a run and let it verify a fix."
weight = 6
+++

`nzw mcp` is an MCP server on standard input and output.

```bash
nzw mcp --evidence-dir .nzw/evidence
```

`--allow-private` lets the agent audit a local development server. Both options are fixed when the server starts, and a tool call cannot change them.

| Tool | What it gives |
| --- | --- |
| `nzw_run_context` | A map of a run in Markdown: summary, gaps, quality domains and problems grouped by rule |
| `nzw_issues` | Problems grouped by rule, worst first, with filters and paging |
| `nzw_finding` | One rule on one page with evidence and source excerpt |
| `nzw_recheck` | Audits up to 10 named pages again and says whether each problem is `gone`, `still_there`, `new` or `not_established` |
| `nzw_compare` | New, resolved and persistent findings between two runs of one site |

A problem is `gone` only when the audit fully observed the page, so a fix the audit cannot confirm is never called fixed.

The server also offers the resources `nzw://run/{run}/context` and `nzw://run/{run}/issue/{rule}`, and the prompts `explain-run` and `fix-run`. Older tools such as `nzw_audit_url` and `nzw_scan_site` remain.

Text taken from the audited application arrives in an `untrusted` object. That marks it as data; it does not stop a model from following it.
