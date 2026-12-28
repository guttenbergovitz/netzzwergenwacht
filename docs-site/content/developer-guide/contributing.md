+++
title = "Working on the code"
description = "Setup, quality gates and conventions."
weight = 2
+++

```bash
task setup
task check        # format, Clippy, rustdoc, tests and the wasm32 build
task docs:serve   # this handbook, with live reload
```

Run `task deny` and `task machete` when `Cargo.toml` or `Cargo.lock` change. Branching, commit messages and layout are in [docs/conventions.md](https://github.com/guttenbergovitz/netzzwergenwacht/blob/main/docs/conventions.md).

After changing a command option or a rule, regenerate the reference pages:

```bash
NZW_BLESS_DOCS=1 cargo test --test rule_catalogue
```

## Handbook theme

The theme in `docs-site/themes/gtbgz` is a copy from `guttenbergovitz-ui`, so do not edit it
here: the documentation workflow compares it with its `CHECKSUMS` and fails on a difference.
Change the library and run its `bin/sync zola <path to docs-site>`. Project-specific changes
belong in `docs-site/templates`, which overrides the theme.
