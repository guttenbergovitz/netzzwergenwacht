+++
title = "Getting started"
description = "What NetzZwergenWacht is, how to install it, run your first audit, pick instruments and configure providers and policies."
sort_by = "weight"
weight = 1
+++

This section takes you from zero to a working deterministic audit, a same-origin scan and a documented configuration file.

NetzZwergenWacht is a **pre-release (`0.5.0-alpha.1`)**. Synthetic loopback fixture and scale benchmarks are published in [Benchmarks and evaluation](@/developer-guide/benchmarks-and-evaluation.md), but detection quality has **not** yet been validated against a corpus of real production applications. Treat findings as evidence to check, not as a certificate or compliance proof.

- Start with [Introduction](@/getting-started/introduction.md) for what the engine does, which problems it solves by role and what it deliberately leaves out.
- Follow [Installation](@/getting-started/install.md) for Docker images, source builds, release binaries and `nzw doctor`.
- Run through [Quick start](@/getting-started/quick-start.md) for your first check, scan, diff and local workbench session.
- Read [Diagnostic instruments](@/getting-started/instruments.md) for optional Chromium, `axe-core`, Lighthouse, `vnu` and `testssl.sh` collectors and their egress boundaries.
- Read [Configuration](@/getting-started/configuration.md) for `nzw.toml`, precedence, model routing, budgets, target policy and retention.
