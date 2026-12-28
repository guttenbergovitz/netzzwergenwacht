# 0055. Typed acquisition intents and dual budgets

## Status

Proposed

## Context

ADR 0005 gives `KommandantZwerg` typed diagnostic tools and a bounded state machine. ADR 0031 defines progressive diagnostic depth (profiles `Reconnaissance`, `Standard`, `Deep`, `Investigation`, `Patrol`) and states two binding rules: a representative baseline sample is decided by deterministic evidence, while agents may request additional targeted acquisition inside an authorised follow-up budget. ADR 0037 places all phases under one shared deadline and budget ceiling.

In current code, a `DiagnosticHypothesis` names its next step as `requested_tool: String` and carries `ToolInvocationRecord` entries for tool calls, and ADR 0031's follow-up budget concept is policy rather than an executable queue. There is no persistent unit of work for a follow-up measurement with an explicit lifecycle, priority, cost class and outcome, and no hard separation between tokens/time reserved for the deterministic baseline and tokens/time spendable on agent proposals.

## Decision

1. **Agents propose typed acquisition intents, never commands.** Follow-up work is requested through a closed, serde-tagged enum `AcquisitionRequest` (with `schemars` schema, no generic JSON blob and no shell or arbitrary script string). Initial variants cover only existing instruments and scope-checked reads:
   - `FetchHttpObservation` (an `AuditTarget` URL already validated by `TargetPolicy` and allowed path scope);
   - `RenderPageWithBrowser` (a URL in scope plus bounded instrument selection);
   - `RunDiagnosticQuery` (an allowlisted `EvidenceQuery` tool identifier plus typed arguments over retained snapshots, with no new network I/O);
   - `CompareWithRetainedRun` (a baseline run reference and target page set within scope).
   Active probes (`nzw probe` or mutating interactions) are never triggered by `AcquisitionRequest`. They can only be proposed as a request for human authorisation under ADR 0056.
2. **Closed intent lifecycle.** Every accepted proposal becomes an `AcquisitionIntent` with an opaque ID, `origin` (`RuleId`, `Kommandant`, or `Human`), `state` (`proposed`, `authorised`, `running`, `satisfied`, `blocked`, `exhausted`, `rejected`, `cancelled`), `priority`, estimated `CostClass`, `reason` (short rationale plus originating `EvidenceRef` or `RuleId`), `blocked_reason`/`rejection_reason` and `content_version`. State transitions are performed only by the orchestrator; the model cannot set `satisfied`.
3. **Policy and budget check before execution.** A pure validation function checks each intent against `TargetPolicy`, the mission's authorised scope, instrument availability (`probe_runtime_capabilities` / configured policy) and the remaining budget before a single packet is sent. Intents failing validation move to `rejected` with a typed reason; intents needing deeper or out-of-baseline authorisation move to `blocked` under ADR 0056.
4. **Two separate budgets under one shared deadline.** `ExecutionBudget` and ADR 0037's shared `Instant` deadline govern the whole run, subdivided into:
   - a **baseline budget** spent by deterministic acquisition (representative and deterministic anomaly-driven samples per ADR 0031). Model proposals can never spend from or reduce it;
   - a **follow-up budget** with explicit hard caps on wall time, number of new acquisitions/pages, browser renders and LLM tokens per mission. Exhaustion of follow-up budget moves remaining open intents to `exhausted`, never failing the completed baseline or turning uninspected items into passes.
5. **RAG-based tool discovery with policy-gated execution.** Tools are discovered through semantic tool retrieval over the expandable `PortableTool` catalogue under ADR 0060, using a stable provider-facing tool set for prompt-cache efficiency. Retrieval proposes candidates only; `TargetPolicy`, scope, instrument availability and `ExecutionBudget`/`BudgetLedger` are enforced in code before every execution (ADR 0008). Intents and acquisition tools exposed or discovered via RAG still pass through the scheduler and budget rules of this ADR.
6. **Quiet mode and non-destructive steering.** The orchestrator wakes the LLM planner only when a wake fingerprint changes: the set of newly available `EvidenceRef`s, terminal intent outcomes, operator steering messages, or open hypothesis statuses. Unchanged fingerprints do not spend LLM calls. Operator steering updates priorities and may cancel or amend not-yet-running intents; running acquisitions honour cancellation tokens and finish or stop cleanly with partial observations preserved.

## First slice

- Serde/schema tests reject unknown `AcquisitionRequest` fields, invalid URLs, targets outside `TargetPolicy` and attempts to request unlisted tools.
- Mock-provider mission test: baseline budget completes deterministically; model proposes three valid follow-ups within a tiny follow-up budget (two run, one ends `exhausted`); model proposes an out-of-policy URL and receives `rejected` without network traffic; a second model wake does not occur when the wake fingerprint is unchanged.
- Operator steering test: submitting steering while an intent is queued reorders or cancels that intent without cancelling already completed baseline observations.

## Consequences

- Agentic autonomy becomes bounded, replayable work items instead of open-ended tool chatter, and the deterministic baseline cannot be starved by a curious model.
- Capped follow-up budgets will deliberately leave interesting lines of investigation unfinished (`exhausted`). That state is surfaced explicitly so operators can raise budget and continue rather than mistaking an unfinished branch for a clean one.
- `requested_tool: String` on `DiagnosticHypothesis` remains readable for historical reports, while new follow-up execution records reference `AcquisitionIntent` IDs.
