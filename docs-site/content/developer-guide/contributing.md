+++
title = "Working on the code"
description = "Setup, quality gates, supply-chain checks, regenerating reference pages, Zola checks, conventions and handbook theme rules."
weight = 7
+++

This repository follows strict compiler, lint, documentation and honesty standards defined in [`docs/conventions.md`](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/conventions.md) and `AGENTS.md`.

## Local setup

```bash
task setup        # fetch dependencies and build
task doctor       # inspect optional instruments and config status
task check        # fmt, clippy (-D warnings), rustdoc (-D warnings), tests and wasm32 build
task docs:serve   # serve this Zola handbook with live reload
```

Run `task desktop:check` explicitly when touching `nzw-desktop`, `nzw-ui` or `nzw-contracts`.

## Quality gates before committing

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
cargo test --all-targets --locked
```

When `Cargo.toml` or `Cargo.lock` changes, also run:

```bash
task deny
task machete
```

## Regenerating reference pages and checking docs

`docs-site/content/reference/commands.md` and `docs-site/content/reference/rules.md` are verified verbatim by `tests/rule_catalogue.rs`. After changing any CLI flag or rule identifier, regenerate them:

```bash
NZW_BLESS_DOCS=1 cargo test --test rule_catalogue
```

Verify handbook integrity, internal `@/...` links and consistency tests:

```bash
cargo test --test docs_consistency --test operational_readiness --test rule_catalogue --locked
zola --root docs-site check
zola --root docs-site build
```

## Language and style rules

- **British English (`en-GB`)** and ASCII identifiers across all technical modules, code, docstrings, documentation, error messages and commit messages (*optimise*, *behaviour*, *defence*, *colour*, *licence*, *normalise*, *artefact*).
- **German (`de-DE`)** for dwarf display names (`ZugänglichkeitsZwerg`), collective branding (`Die Zwergenbrigade`) and the motto (`Kleine Zwerge. Große Sorgfalt.`).
- **No `.unwrap()`, `.expect()` or `panic!`** in production code; propagate errors with `Result` and `?`.
- **No `#[allow]`**: use `#[expect(lint, reason = "...")]` with a concrete invariant.
- **No needless `.clone()` or runtime heap allocation:** borrow, consume `self` or share via `Arc::clone(&x)`.
- **Public Beads rule:** never write secrets, API keys, credentials, private target URLs, raw customer data or `.specs/` notes into Beads (`refs/dolt/data` is public).

## Branching and commits

Follow **Git Flow** (`main`, `develop`, `feature/*`, `fix/*`, `perf/*`, `release/*`, `hotfix/*`) with atomic **Conventional Commits** in `en-GB`. Do not commit temporary scratchpads under `.specs/`.

## Handbook theme

The theme in `docs-site/themes/gtbgz` is copied from `guttenbergovitz-ui`. **Do not edit it in this repository**: the documentation workflow compares it against its `CHECKSUMS` file and fails on any difference. Project-specific template overrides belong in `docs-site/templates/`.
