# 0050. MCP interface for agents over the Workbench service

## Status

Accepted

## Context

ADR 0036 gives external coding agents an MCP server with three live audit tools and six tools that read the evidence store. They return rows as the store holds them. An agent that is asked a broad question, such as what blocks a release or why accessibility did not pass, or that is asked to fix what an audit found, cannot do either with them.

Facts checked on 2026-12-04 in `src/mcp.rs` and the evidence store:

- The server speaks protocol version 2024-11-05 and declares only the `tools` capability. It has no `resources` and no `prompts`.
- No tool returns the verdicts of a run, its coverage, the theme of a finding, whether a finding is waived, or the summary. The Workbench shows all of them through `LocalWorkbench`.
- The store holds runs, pages, resources and which pages use them, findings with their evidence and source excerpts, systemic issues, graph results and verdicts. It does not hold the detailed browser evidence (rendered blocks, network timings, accessibility nodes) that the live investigation reads from an `EvidenceSnapshot`.
- `nzw_audit_url` and `nzw_scan_site` run a full audit and return a short summary. They do not say which problem of an earlier run is gone.
- The `llm` report format marks text from the audited application with `<untrusted_audit_evidence>`. The store tools return raw JSON without that mark.
- The MCP specification of 2025-06-18 lets a tool return `structuredContent` with an `outputSchema`, lets a server offer `resources` read by URI and `prompts` with arguments.

## Decision

1. The MCP server gets a second set of tools that read through `LocalWorkbench`, the service the Workbench window uses, so an agent and a person see the same verdicts, themes, waivers and summary. The nine tools of ADR 0036 stay as they are, so no existing client breaks.
2. Tools that answer questions: `nzw_run_context` (the agent Markdown of ADR 0049 for a run), `nzw_issues` (problems grouped by cause, each with the number of pages, the worst severity, the engine's remediation and a sample of URLs, filtered like the Findings screen, in the order of the Findings screen, paged), `nzw_finding` (one problem in full: pages, evidence, source excerpt with line and column, waiver) and `nzw_compare` (what is new, resolved or unchanged between two runs, with the reasons when they cannot be compared).
3. A tool that closes the loop after a fix: `nzw_recheck` audits the pages the agent names, within an `ExecutionBudget`, and compares them with a baseline run. For each problem it answers one of four things: gone, still there, new, or not established. Gone means that the same rule was evaluated and found nothing. A rule that could not be evaluated is not established, which is never reported as gone (ADR 0041). The comparison of the Workbench already makes this distinction: a finding it cannot confirm, because the page was not fully observed or more checks were unavailable, is listed as unconfirmed and not as resolved, and `nzw_recheck` uses the same rules.
4. A problem has an identifier that stays the same between runs, built from its rule and page, so `nzw_compare` and `nzw_recheck` speak about the same problem. The identifier of the agent Markdown (`F001`) stays local to its file, and the Markdown also lists the stable identifier.
5. Every answer says what it cut short and what it could not establish, and a missing fact is never an empty field that reads as a result. Lists are paged with a cursor and say how many entries are left.
6. Text that comes from the audited application is in fields named `untrusted`, and longer text is fenced as in ADR 0049. The store tools of ADR 0036 and the `llm` report format are checked for the same weakness, and a closing mark that audited text can produce is escaped. This is a separate task, since it concerns tools that exist today.
7. The server returns `structuredContent` with an `outputSchema` and the same data as text, declares the `resources` and `prompts` capabilities and moves to protocol version 2025-06-18, while still answering a client that asks for 2024-11-05. Resources are the run context and one problem, read by URI. Prompts are `explain-run` and `fix-run`. A prompt is a workflow for the agent and is not engine output: `fix-run` says to take the first problem, find its cause in the code, change it, call `nzw_recheck`, and stop when new problems appear. The engine gives no advice that its own facts do not carry (ADR 0048).
8. Only `nzw_recheck` uses the network. The rule of ADR 0036 stays: `allow_private` is fixed when `nzw mcp` starts, so checking a local development server needs `nzw mcp --allow-private` and a tool call cannot raise it. Page and depth caps and the `ExecutionBudget` apply.
9. The order of work is three steps. First the tools that answer questions and the marking of untrusted text. Then `nzw_compare`. Then `nzw_recheck`, the resources and the prompts.

## Step 1

Decided while building the first step: the new tools take no path and read the directory fixed by `nzw mcp --evidence-dir`. `nzw_run_context` returns a map and not the full file of ADR 0049. A problem is addressed by its rule and page, with no invented identifier, which is what the comparison of the Workbench already pairs by. The notice on the store tools follows their rows so that a client reading the first block as JSON keeps working. The response types are in the engine (`application::agent`) because only the MCP server uses them.

## Step 2

`nzw_compare` takes an optional `current` (the latest run) and an optional `baseline` (the previous run of the same site, seed and crawl limits, found as the trend does). It lists at most 50 findings of each kind, worst first, with the total and how many were left out. A comparison that cannot be made lists no change, because then nothing is new or resolved.

## Step 3

`nzw_recheck` records each page audit as a run, since every interface records the runs it makes (ADR 0041). The comparison of a page with a crawl cannot set the totals of unavailable checks against each other, because they cover a whole crawl on one side and one page on the other. A finding is therefore called gone only when its specialist had no check lacking evidence in the audit, and new only when its specialist had none lacking in the baseline. This makes a fix that the audit cannot confirm `not_established`. The cost is that many findings of a specialist whose instruments are not installed (accessibility without axe, performance without Lighthouse) cannot be called gone until the instrument is there. A page must be on the application the baseline audited, so a recheck cannot audit another site. Resources are `nzw://run/{run}/context` and `nzw://run/{run}/issue/{rule}`, and prompts are `explain-run` and `fix-run`.

## Not decided

Whether the detailed browser evidence is stored so that an agent can ask about it, whether `nzw_recheck` can also start from a local file and not a URL, and a German wording of the prompts.

## Consequences

- An agent can answer a broad question from a few calls and can check its own fix. Whether it does so better than with the nine older tools has not been measured, and the interface has not been tried with an agent.
- A model can still follow instructions that a page hides in its text. Marking and fencing say what the text is and keep it out of the structure of the answer. They do not stop a model from reading it.
- The server has to implement `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list` and `prompts/get`, and negotiate the protocol version.
- A stable identifier built from rule and page treats two findings of one rule on one page as one problem. The comparison of the Workbench already does the same.
- `nzw_recheck` costs network time and is bounded by a budget, so a large site is rechecked page by page and not as a whole.

## Status history

- Implementation status note (2026-12-29): the MCP agent interface described here is implemented in code, but the ADR status is deliberately held at `Proposed` until legacy `db_path` store access in MCP tools is aligned with C3 fixed-evidence-directory, read-only store confinement (`netzzwergenwacht-a7v.3.3`). Promote to `Accepted` once that reconciliation is closed.
- 2026-12-29 promotion to `Accepted`: the agent-interface decision itself is settled and implemented; per `docs/adr/README.md` an `Accepted` status marks the normative decision rather than the absence of tracked audit defects. Remaining legacy `db_path` store-access hardening is tracked against this decision in `netzzwergenwacht-a7v.3.3` (C3) rather than holding the ADR at `Proposed`.
- 2026-12-30 reconciliation (`netzzwergenwacht-a7v.3.3`, `b0a8687` / `e4a8bae`): MCP store tools now canonicalise and confine `db_path` inside the fixed `options.evidence_dir` and open databases via `EvidenceStore::open_read_only`, with bounded line reading, per-session request/live-audit caps and full `Origin` checks in `LocalWorkbench::recheck`.
