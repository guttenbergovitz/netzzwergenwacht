# 0042. Desktop-first, web-capable application service boundary

## Status

Proposed

## Context

The Business Workbench ships desktop first and must be able to run in a browser later (ADR 0041). Desktop executes the engine locally with a local evidence store and local instruments. Web needs server-side execution, central persistence, jobs, streaming, authentication and quotas. The shared UI therefore cannot touch the filesystem, spawn processes or link native instrument code.

Verified facts (crates.io, 2026-12-01): the stable Dioxus release is `0.7.10` (MSRV 1.83). `0.8.0-alpha.4` is the newest pre-release. The repository MSRV is 1.100. Desktop and web renderer details, `dx` tooling and the interaction between the Dioxus runtime and the engine's Tokio runtime are not yet verified in this repository.

The repository is one crate with a library and a `nzw` binary. The brief lists target components (`nzw-core`, `nzw-store`, `nzw-runtime`, `nzw-application`, `nzw-cli`, `nzw-api`, `nzw-ui`, `nzw-desktop`, `nzw-web`) as a target architecture, not a migration order.

## Decision

1. Target the stable Dioxus 0.7 line. Do not adopt 0.8 pre-releases for the milestone 1 demonstration. Revisit when 0.8 is stable.
2. The UI talks to the engine through one typed asynchronous application service. Request and response types are serialisable and contain no native handles. Events reuse the diagnostic event model.
3. Introduce the service as a concrete local implementation first. Add a trait or enum for local and remote variants only when the remote implementation (milestone 4) exists. No speculative abstraction.
4. Introduce crates incrementally, only where a boundary has measurable value. The first candidate is a small crate holding the serialisable contracts the UI needs, so the UI compiles for `wasm32` without the engine's native dependencies. Whether the existing domain types can move there cheaply is decided by a spike, not assumed.
5. `nzw-ui` (shared components) must not depend on `reqwest`, `turso`, process execution or the browser adapter. `nzw-desktop` is the host that wires the local service. `nzw-web` and `nzw-api` are milestone 4.
6. Do not build web infrastructure (authentication, job queue, quotas, central store) in milestone 1.

## Consequences

- The workspace migration stays small and driven by the spike result. Existing CLI, Ratatui and MCP code keep their paths.
- A wasm-compatibility check for the UI crate becomes a CI gate once the crate exists.
- The decision to use a native WebView renderer (Dioxus desktop default) versus alternatives is confirmed by the spike, including macOS, Linux and Windows behaviour.
- Dioxus brings a large dependency tree. `cargo deny` and `cargo machete` must stay green and build-time impact is measured.
