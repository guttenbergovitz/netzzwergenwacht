# 0039. Durable audit recovery and evidence

## Status

Accepted

## Context

The crawl checkpoint currently records scheduling hints, while recovery treats visited URLs as completed without restoring their diagnostic results. Periodic checkpoints omit in-flight work, and the checkpoint can be cleared before the final crawl report is persisted. A process interruption can therefore lose evidence or leave neither a complete result nor a faithful recovery point.

The alternatives are to treat the frontier checkpoint as the source of truth, or to make committed evidence and explicit task completion authoritative while using checkpoints only to resume scheduling. The latter supports evidence-first recovery and idempotent retries.

## Decision

1. A page/task is durably complete only after its reconstructive evidence and completion state have committed successfully.
2. Recovery rebuilds prior results only from committed, reconstructive evidence and requeues every task without a durable completion record. Visited/frontier URLs alone never establish completed evidence. Until per-task result reconstruction exists, recovery must re-acquire from the seed rather than skip visited URLs.
3. Checkpoints preserve enough scheduling identity to resume deterministically, including URL, depth, discovery provenance and in-flight work. Checkpoint read/write/clear failures are explicit execution failures, not budget exhaustion.
4. Finalisation records a durable completed run before recovery state is removed. Crashes between these steps must be safe to retry and must not hide a completed result or discard a partial one.
5. One absolute execution deadline governs collection and persistence. On expiry, the system returns or reconstructs an explicit partial result from committed evidence; it never substitutes an empty success-shaped summary. Any finalisation headroom is reserved within that deadline.
6. Acceptance consumes stable finding identity, actual finding origin and explicit coverage/persistence outcomes. Missing or unavailable evidence cannot imply a pass.

## Consequences

- The evidence store, rather than an in-memory frontier or progress event, becomes authoritative for what the audit has proven.
- Persistence and recovery need explicit task/run states and idempotent transitions; the exact schema change remains subject to existing store transaction capabilities.
- Recovery may repeat acquisition when reconstructive evidence is unavailable, but must not silently omit prior evidence. The current safety-first implementation re-acquires visited pages; this is correct but not yet efficient durable recovery.
- Deadline and persistence failures may produce partial or error outcomes even when useful observations exist; those observations remain inspectable.
- P0 acceptance requires process-level interruption/restart comparison against an uninterrupted run, including forced termination windows and semantic evidence comparison. The current page-bound restart test is an intermediate regression guard, not full proof. A unit test of checkpoint serialisation is insufficient.
