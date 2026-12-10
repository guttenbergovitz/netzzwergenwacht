# 0042. Desktop-first, web-capable application service boundary

## Status

Accepted

## Context

The Business Workbench ships desktop first and must be able to run in a browser later (ADR 0041). Desktop executes the engine locally with a local evidence store and local instruments. Web needs server-side execution, central persistence, jobs, streaming, authentication and quotas. The shared UI therefore cannot touch the filesystem, spawn processes or link native instrument code.

Verified facts (crates.io, 2026-12-01): the stable Dioxus release is `0.7.10` (MSRV 1.83). `0.8.0-alpha.4` is the newest pre-release. The repository MSRV is 1.100. A spike (2026-12-01, macOS aarch64) established:

- A Dioxus desktop window runs `execute_check_observed` and `execute_scan_observed` on Dioxus's multi-thread Tokio runtime and receives their events. During a 1,000-page loopback crawl in a release build the UI task's worst scheduling gap was 12 to 22 ms (197 ms in a debug build).
- The `netzzwergenwacht` library does not build for `wasm32` (for example `crossterm`). The `domain` and `brigade` modules alone build for `wasm32-unknown-unknown` with `serde`, `serde_json`, `schemars`, `thiserror` and `url`.
- Dioxus adds about 190 unique crates (516 to 707) and raises `cargo deny` duplicate warnings from 32 to 75. Licence checks fail on `libfuzzer-sys` (NCSA), reached only through `dioxus-desktop`, `image`, `ravif` and `rav1e`. Advisories and sources pass.
- A crate depending on the engine needs the engine's `Cargo.lock`, because the exact `turso` pre-release pin otherwise resolves an incompatible `turso_sdk_kit`.

Not yet verified: Linux and Windows WebView behaviour, the `dx` CLI, the web renderer, packaging.

The repository is one crate with a library and a `nzw` binary. The brief lists target components (`nzw-core`, `nzw-store`, `nzw-runtime`, `nzw-application`, `nzw-cli`, `nzw-api`, `nzw-ui`, `nzw-desktop`, `nzw-web`) as a target architecture, not a migration order.

## Decision

1. Target the stable Dioxus 0.7 line. Do not adopt 0.8 pre-releases for the milestone 1 demonstration. Revisit when 0.8 is stable.
2. The UI talks to the engine through one typed asynchronous application service. Request and response types are serialisable and contain no native handles. Events reuse the diagnostic event model.
3. Introduce the service as a concrete local implementation first. Add a trait or enum for local and remote variants only when the remote implementation (milestone 4) exists. No speculative abstraction.
4. Introduce crates incrementally, only where a boundary has measurable value. The first candidate is a small crate holding the serialisable contracts the UI needs, so the UI compiles for `wasm32` without the engine's native dependencies. The spike shows `domain` and `brigade` are already free of native dependencies. Events need their serialisable payloads separated from the Tokio-based sink first.
5. `nzw-ui` (shared components) must not depend on `reqwest`, `turso`, process execution or the browser adapter. `nzw-desktop` is the host that wires the local service. `nzw-web` and `nzw-api` are milestone 4.
6. Do not build web infrastructure (authentication, job queue, quotas, central store) in milestone 1.

## Consequences

- The local service exists as `application::LocalWorkbench` with serialisable `nzw-contracts::workbench` types. It is concrete; a trait joins it to a remote service when that exists.
- The first boundary is in place: `nzw-contracts` (run lifecycle and verdict vocabulary, wasm-safe), `nzw-ui` and `nzw-desktop`. The engine re-exports the moved types, so existing callers did not change. Further types move only when an interface needs them.
- The workspace migration stays small and driven by the spike result. Existing CLI, Ratatui and MCP code keep their paths.
- A wasm-compatibility check for the UI crate becomes a CI gate once the crate exists.
- The native WebView renderer (Dioxus desktop default) works on macOS. Linux and Windows behaviour is checked before the milestone 1 demonstration.
- The workspace shares one `Cargo.lock`. `deny.toml` needs a recorded decision for the `libfuzzer-sys` NCSA licence.
- Dioxus brings a large dependency tree. `cargo deny` and `cargo machete` must stay green and build-time impact is measured.

## Open verification items

- Linux and Windows WebView behaviour remains unverified (`netzzwergenwacht-e34.2.8`); the desktop demonstration is macOS-verified until it closes.
- The `dx` CLI, the web renderer and packaging are unverified; they belong to milestones 3 and 4 and no claim is made for them here.
