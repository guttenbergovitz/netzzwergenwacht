+++
title = "Reference"
description = "Generated CLI commands and rules, exit codes, error reference, glossary and troubleshooting."
sort_by = "weight"
weight = 3
+++

The command and rule pages are generated directly from the Rust code and binary; `tests/rule_catalogue.rs` fails whenever they drift.

- [Commands](@/reference/commands.md) — exact `--help` output of all 16 `nzw` subcommands (generated).
- [Exit codes](@/reference/exit-codes.md) — full per-command exit-code matrix and precedence rules.
- [Rules](@/reference/rules.md) — all **323** rule identifiers grouped by theme (generated).
- [Errors](@/reference/errors.md) — error categories, exact conditions and operator actions.
- [Glossary](@/reference/glossary.md) — canonical NetzZwergenWacht terms and their exact meaning.
- [Troubleshooting](@/reference/troubleshooting.md) — symptoms, causes and fixes across setup, audits, scans, diffs, auth, probes and workbenches.
