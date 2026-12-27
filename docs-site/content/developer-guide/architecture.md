+++
title = "Architecture"
description = "Collection, evidence, analysis and the interfaces over them."
weight = 1
+++

1. **Collection** gathers typed observations over HTTP, TLS, headless Chromium and external tools.
2. **Evidence** is an `EvidenceSnapshot`. It is the only input to analysis; nothing measures the target again from another source.
3. **Analysis** applies deterministic rules. Optional agents query the same snapshot.
4. **Storage** records runs, findings and verdicts. Stored verdicts are read back, never recomputed.
5. **Presentation**: command line, terminal workbench, desktop workbench and MCP.

| Crate | Purpose |
| --- | --- |
| `netzzwergenwacht` | Engine and the `nzw` binary |
| `nzw-contracts` | Types shared by the interfaces; compiles for `wasm32` |
| `nzw-ui` | Dioxus components and screens; links no engine or network code |
| `nzw-desktop` | Native window and local application service |

A missing, skipped or failed measurement is a different state from zero and from a pass, everywhere.
