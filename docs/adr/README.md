# Architecture Decision Records (ADRs)

Short, factual records of significant technical decisions made in NetzZwergenWacht.

## Rules (KISS)

- One decision per file, named `NNNN-short-kebab-title.md` (for example, `0001-rewrite-netzzwergenwacht-in-rust.md`).
- Keep each ADR concise and grounded in verified facts.
- Record real context, the decision made, and its trade-offs. Do not invent teams, rollout schedules, governance boards, or approval workflows.
- Once accepted, an ADR's decision body (`## Context`, `## Decision`, `## Consequences` and sketches) is immutable. Do not rewrite accepted decision text when code diverges or a later ADR narrows or extends it.
- Record amendments and implementation facts in two places only:
  1. the `## Status` line (`Accepted (Amended by NNNN)` or `Accepted (Amended by NNNN, NNNN)` for partial amendments), and
  2. a trailing `## Status history` section appended at the end of the file with dated, factual notes explaining what changed and where.
- A full replacement uses `Superseded by NNNN`. A partial replacement or clarification keeps the base decision accepted with `Accepted (Amended by NNNN)` (for example, ADR 0032's engine choice amended by ADR 0033 while its durability rules stand). Record reciprocal context in the amending ADR's `## Status history` too.

## Allowed statuses

Every ADR has one `## Status` heading. Immediately after a blank line, the status value is a single line equal to one of:

- `Proposed`
- `Accepted`
- `Accepted (Amended by NNNN)` or `Accepted (Amended by NNNN, NNNN)` (four-digit ADR numbers, strictly ascending, separated by `, `)
- `Superseded by NNNN` (a four-digit ADR number that is not this ADR)

No dates, trailing periods, `ADR` prefixes, parenthetical `Amends ...` forms or legacy `- **Status**:` bullets belong in the status value. Dates and amendment context go in `## Status history`. `tests/docs_consistency.rs` enforces this grammar and checks that referenced ADR numbers exist.

`Accepted` describes the normative decision target. Known divergences between accepted ADR text and current code are tracked in Beads (notably epics `netzzwergenwacht-our` and `netzzwergenwacht-a7v`) and summarised in `## Status history`, rather than silently rewriting the decision body.

## Template

```markdown
# NNNN. Short descriptive title

## Status

Proposed | Accepted | Accepted (Amended by NNNN) | Superseded by NNNN

## Context

What problem or constraint requires a decision, and what real options were considered?

## Decision

What was chosen and why.

## Consequences

What becomes easier, what becomes harder, and what risks or trade-offs are accepted.
```
