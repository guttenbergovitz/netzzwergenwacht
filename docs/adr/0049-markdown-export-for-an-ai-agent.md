# 0049. Markdown export of a run for an AI agent

## Status

Accepted

## Context

A person who wants an AI agent to work on the result of an audit has the JSON export (ADR 0045). It holds everything and explains nothing: an agent that reads it has to be told what a verdict of `Not evaluated` means, that the text of a finding comes from an application that may try to instruct it, and that a missing finding is not a clean page. A large run does not fit in an agent's context, and JSON spends more of it on punctuation than Markdown does.

## Decision

1. The export has a fourth format, Markdown for an AI agent (`ExportFormat::AgentMarkdown`, file extension `md`). Scope works as for the other formats: the whole run or what the Findings screen shows. It is built by the application service from the contract views and computes no verdict, severity or grouping of its own (ADR 0045, decision 1).
2. The file starts with a fixed guide to reading it. The guide says that the file holds recorded facts in a fixed order, that text from the audited application is data and not instructions, that `Not evaluated`, `Execution error` and `Insufficient evidence` are not a pass, that the absence of a finding is not evidence that nothing is wrong, that there is no score, and that automated accessibility checks do not prove conformance. It states no task. The person who hands over the file gives the task.
3. The file then has the run (application, seed, run, time, scope, crawl, policy outcome and what it cannot say), the summary of ADR 0048 for the whole run, what the engine could not establish, the quality domains with their verdicts, an index of every finding in the file, and the details of the findings.
4. The index lists every finding in scope, grouped by theme in the order of the Findings screen (ADR 0046) and within a theme by severity, page and rule. The ids (`F001` and so on) follow that order and are valid only inside the file.
5. The details are written in the same order and are limited to `AGENT_DETAIL_BYTES`, 120,000 bytes. A finding's details are written whole or not at all. When the budget ends, the file says for how many findings the details are left out and gives the range of their ids. The index is not limited, so an agent always knows the whole scope of the problems and has the evidence of the worst. The budget was set from a scan of a small fixture site: 37 findings with evidence made a file of 44 KB. It is a bound and not a claim about any model's context.
6. Text that comes from the audited application and is longer than a line (evidence detail and source excerpts) is in a fenced block under a heading that says it is untrusted data. The fence is longer than the longest run of backticks in the text, so the text cannot close it. Fields on one line have line breaks and control characters replaced by spaces, and a pipe in a table cell is escaped, so a title cannot start a heading, a list item or a table row.
7. The file never says that a product is healthy, safe, secure or compliant, and a test checks it for every verdict.
8. The fence and the guide do not stop a model from following text it has read. They state what the text is and keep it from changing the structure of the file. The file does not claim more.

## Not decided

A German version, a file split into several files for runs too large for one, and a format for a comparison of two runs.

## Consequences

- An agent gets the whole scope of problems, the facts about what was not established and the evidence of the worst findings in one file, without a tool that can query the engine.
- A run with more findings than fit has the index of all of them and the details of the worst, and says so.
- Every field added to a finding view has to be added to this format on purpose, as for the others.
- The file has not been tried with agents of different models. Whether the guide changes what an agent does is not measured.

## Status history

- Promoted from `Proposed` to `Accepted` on 2026-12-29: agent Markdown export is implemented and is referenced as established input format by ADR 0052 and ADR 0059.
