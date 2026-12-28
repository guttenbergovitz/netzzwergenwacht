# Engineering and Git Conventions

Standards for code, documentation, branching, and commits in NetzZwergenWacht.

## Language and in-code documentation

- **British English (`en-GB`)**: all source code identifiers, technical module names (ASCII-only, e.g. `analysis::accessibility`, `analysis::semantics`, `analysis::performance`, `analysis::security`), comments, docstrings, ADRs, configuration, error messages, CLI descriptions, reports, and commit messages — avoid Americanisms (for example: *optimise*, *behaviour*, *defence*, *colour*, *licence*, *normalise*, *artefact*, *initialise*).
- **German (`de-DE`)**: dwarf display names (which may contain umlauts, e.g. *ZugänglichkeitsZwerg*), collective branding (*Die Zwergenbrigade*), motto (*Kleine Zwerge. Große Sorgfalt.*), and selected decorative presentation elements. Do not mix German and English within individual dwarf names.
- Keep prose plain and direct.
- In-code documentation should explain **purpose, invariants, and trade-offs** so both developers and LLMs understand *why* a piece of code exists and what guarantees it upholds. Do not narrate trivial mechanics that are already obvious from the code.
- Mark a known shortcut's limit or precondition where it is introduced, so later readers can tell what the shortcut does not cover.

## Rust coding standards

### Error handling

- Do not use `.unwrap()` or `.expect()` in production paths as a shortcut (`clippy::unwrap_used` and `clippy::expect_used` are denied).
- Propagate errors explicitly via `Result` and `?`, using well-typed domain errors at module boundaries.
- Never coerce a failed, skipped, or unavailable measurement into `0` or a passing check; use `Measurement<T>`.
- Tests may use `.unwrap()` / `.expect()` freely (allowed via `clippy.toml`).

### Lint exceptions

- Never write `#[allow(...)]` or `#![allow(...)]` (`clippy::allow_attributes` is denied in `[workspace.lints.clippy]`). Write `#[expect(lint, reason = "...")]` instead so the compiler warns once the expectation is no longer fulfilled.
- State the concrete invariant or bound in `reason` (for example, that a percentage was checked to lie within `0.0..=100.0` before an integer cast, or that booleans in a serialised contract are independent facts rather than a state machine), not a generic phrase.
- When `unfulfilled_lint_expectations` fires, remove the `#[expect]` or delete dead code — do not silence the warning with a wider reason or a fresh `#[expect]`.

### Ownership and allocations

- Avoid gratuitous `.clone()` calls, unnecessary `Arc<Mutex<_>>`, or `Box<dyn ...>` introduced merely to appease the borrow checker.
- Prefer borrowing (`&T`, `&[u8]`, `Cow<'_, str>`) and clear ownership transfer. Clone only when the ownership model genuinely requires it or when working with cheap, intentional handles (such as `bytes::Bytes` or `Arc` for shared immutable snapshots).

### Architecture and types

- Maintain strict boundaries between `domain`, `collection` (HTTP/TLS/browser/adapters), `analysis` (deterministic Zwerge), `persistence`, `intelligence` (optional AI), and `cli`.
- Analysers must consume `&EvidenceSnapshot` and must never perform uncontrolled network I/O.
- Use explicit domain types (newtypes, enums) to make invalid states unrepresentable instead of passing raw strings, integers, or generic JSON maps across layers.
- Keep dependencies minimal and justified. Every external crate must earn its place.

### Tooling and lints

- Format all code with `rustfmt` (`cargo fmt --all`).
- Treat `clippy` warnings seriously (`cargo clippy --all-targets --locked -- -D warnings`), including `missing_docs`, `pedantic`, `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `dbg_macro`, and `clone_on_ref_ptr`.
- Practise test-driven development (TDD): define expected behaviour, edge cases, and failure modes in tests alongside or before implementation.
- To evaluate a candidate lint before enforcing it, run `task lint:ratchet LINTS="clippy::lint_name"` (`task lint:ratchet` defaults to `clippy::as_conversions`). It is a non-gating counter and never part of `task check`; a lint enters `Cargo.toml` only once the codebase is at zero violations.

## Dependency policy

`deny.toml` is the policy and `cargo deny check` (`task deny`, and the `supply-chain` CI job)
enforces it. The engine fetches untrusted network content, so dependencies are part of its
attack surface.

- **Advisories and yanked crates** fail the check. An `ignore` entry needs a dated reason and
  is removed as soon as a fix exists.
- **Licences** are an allow-list compatible with an MIT binary. MPL-2.0 is accepted only as
  file-level copyleft (`scraper`'s CSS stack). Add a licence only in a reviewed commit.
- **Sources** are crates.io only; git dependencies are denied.
- **Native TLS libraries** are denied through `openssl-sys` in `[bans]`: the HTTP and TLS stack is pure `rustls`, so a transitive dependency must never pull in C OpenSSL.
- **Pre-release dependencies** need a recorded reason. `turso` is pinned with `=` to an exact
  `0.9.0-pre.N` version behind `EvidenceStore` (ADR 0032, ADR 0033). Update it deliberately: read the
  release notes, run `tests/durable_recovery.rs` and the evidence-store tests, and record any
  store-format change in `SCHEMA_VERSION` with a forward-only migration.
- **`rusqlite` (dev-dependency only)** exists for `tests/evidence_store_spike.rs`, the measured
  comparison behind ADR 0028 and ADR 0032. It is never linked into the `nzw` binary. Remove the
  spike and the dependency together if the ADR ever supersedes that measurement.

## Local quality gate

Run the same checks as CI before every commit:

```bash
task check      # fmt:check, lint, doc (-D warnings), and test
```

Without Task:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
cargo test --all-targets --locked
```

## Workspace layout

The repository is a Cargo workspace. The engine crate `netzzwergenwacht` stays at the root with its library, the `nzw` binary and its integration tests. Crates under `crates/` hold what an interface needs without the engine:

| Crate | Purpose | Depends on |
|---|---|---|
| `nzw-contracts` | Serialisable types shared by every interface (run lifecycle, verdict and finding vocabulary, the Workbench service's requests, views and events). Compiles for `wasm32`. | `serde`, `schemars` |
| `nzw-ui` | Shared Dioxus components. Compiles for `wasm32`. | `nzw-contracts`, Dioxus |
| `nzw-desktop` | Native host: the window and the local application service, which it feeds to the shared screens as plain data. | the engine, `nzw-contracts`, `nzw-ui`, Dioxus desktop |

Rules:

- A type moves into `nzw-contracts` only when an interface that cannot link the engine needs it. The engine re-exports it under its original path, so callers do not change.
- `nzw-contracts` and `nzw-ui` never depend on the engine, the network or TLS stacks, the evidence store, the terminal or the async runtime. `tests/workspace_boundary.rs` enforces it.
- Version, edition, `rust-version`, licence, repository and lints are inherited from the workspace root (`[workspace.package]`, `[workspace.lints]`). A release bumps one version.
- `default-members` excludes `nzw-desktop`, because it needs the platform webview; use `task desktop:check` for it. `task wasm` is part of `task check`.

## Branching and releases (Git Flow + SemVer)

NetzZwergenWacht uses **Git Flow** with **Semantic Versioning (`MAJOR.MINOR.PATCH`)**:

- `main` — release-ready history (currently preserving the frozen Python reference until `rewrite/rust` is approved for merge).
- `develop` — integration branch for upcoming releases.
- `rewrite/rust` — active Rust rewrite branch.
- `feature/<short-name>` — branched from `develop` (or `rewrite/rust` during the rewrite), merged back into its parent.
- `release/<version>` / `hotfix/<short-name>` — release preparation and urgent fixes.

### Cutting a release

While the major version is `0`, a breaking change bumps `MINOR` and a compatible change bumps `PATCH`. `develop` carries the next version with an `-alpha.N` or `-beta.N` suffix in `Cargo.toml`.

1. `git flow release start <version>` from `develop`.
2. Set `version` in the root `Cargo.toml` (`[workspace.package]`, shared by every crate), refresh `Cargo.lock`, and turn `[Unreleased]` in `CHANGELOG.md` into `[<version>] - <date>`, followed by a fresh empty `[Unreleased]`.
3. Run `task check:all`, `task deny` and `task machete`.
4. Finish the release, then tag `v<version>` on `main`. The `release.yml` workflow builds binaries for `v*` tags.
5. Merge back into `develop` and raise the next pre-release version.

Pre-release tags such as `v0.3.0-alpha.1` are published as pre-releases.

## Commit messages (Conventional Commits)

All commits must follow [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<optional-scope>): <imperative summary>

<optional body explaining why and any notable trade-offs>
```

Allowed types: `feat`, `fix`, `refactor`, `perf`, `docs`, `test`, `build`, `ci`, `chore`.
- **Atomic commits:** Each commit should represent one cohesive, reviewable change.
- **Subject line:** Imperative mood, lowercase, no trailing full stop, under 72 characters.
- **Scope:** Concise module or area name (`domain`, `collect`, `analysis`, `cli`, `adr`, `docs`, `rust`).
- **No AI attribution:** Never add `Co-Authored-By` trailers for AI tools, "Generated with" footers, or any tool advertising to commit messages, PR descriptions, or code comments. Commits are authored by the human developer.
