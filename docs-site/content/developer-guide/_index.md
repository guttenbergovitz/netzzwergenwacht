+++
title = "Developer guide"
description = "System guarantees, architecture, agentic safeguards, benchmarks, project status, full ADR index and contribution workflow."
sort_by = "weight"
weight = 4
+++

This section explains what NetzZwergenWacht guarantees today, how the Rust workspace is structured, which parts remain alpha or planned, and how to contribute safely.

- Read [System guarantees](@/developer-guide/guarantees.md) for the exact engineering contract and explicit non-guarantees.
- Read [Architecture](@/developer-guide/architecture.md) for the pipeline, module map, workspace crates and non-negotiable invariants.
- Read [Agentic architecture](@/developer-guide/agentic-architecture.md) for `KommandantZwerg`, Rig `0.47.2` tool RAG, dual budgets, L0–L3 approvals and trust gates.
- Read [Benchmarks and evaluation](@/developer-guide/benchmarks-and-evaluation.md) for synthetic 15-scenario detection and 100/1,000/10,000-page scale measurements with honest caveats.
- Read [Status and roadmap](@/developer-guide/status-and-roadmap.md) for the maturity matrix and phased direction.
- Browse the [ADR index](@/developer-guide/adrs.md) for every recorded decision (`0001`–`0064`) and its canonical status.
- Read [Working on the code](@/developer-guide/contributing.md) for setup, quality gates, doc generation and conventions.
