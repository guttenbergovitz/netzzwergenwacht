# 0043. Managed diagnostic runtime for desktop distribution

## Status

Proposed

## Context

The engine drives external instruments through adapters (`src/adapters`): Chromium, Lighthouse, axe-core, `vnu`, `testssl.sh` and Node.js where those need it. Today they are discovered on the host (`probe_runtime_capabilities`). A desktop product for non-engineers cannot ask users to install them by hand. Dioxus does not bundle them.

The real dependency set, licences, sizes and per-platform availability have not been audited.

## Decision

1. Audit the actual instrument dependencies and licences before choosing a distribution strategy.
2. Build a Runtime Manager only after the audit, as milestone 3 work. It is a versioned manifest, system discovery, controlled download with integrity verification, safe extraction, process lifecycle and explicit capability degradation reported to the UI.
3. Missing instruments reduce reported coverage. They never produce a pass (ADR 0017).
4. Offer a lite distribution (instruments on demand) first. A full bundle is a later option. Neither blocks the first demonstration.
5. All downloads and subprocesses honour `ExecutionBudget` and cancellation.

## Consequences

- Milestone 1 uses instruments already installed on the machine and shows their availability honestly.
- Packaging, signing, update and licence-compliance work is deferred and sized by the audit.
- Download and extraction are new attack surface and are reviewed against `nzw-security-audit`.
