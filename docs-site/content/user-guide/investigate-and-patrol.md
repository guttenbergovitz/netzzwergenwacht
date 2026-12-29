+++
title = "Investigations and patrols"
description = "Hypothesis-driven investigation with a model, and recurring patrols."
weight = 3
+++

## Investigations

```bash
export NZW_LLM_API_KEY=...        # or OPENAI_API_KEY / ANTHROPIC_API_KEY
nzw investigate https://example.org --objective "Assess release readiness"
nzw investigate https://example.org --format markdown --audience po
```

`KommandantZwerg` proposes hypotheses, queries the collected evidence and must cite the observation it relied on. A hypothesis without a citation is recorded as inconclusive. The configured model provider receives findings and page excerpts; see [Security and privacy](@/user-guide/security-and-privacy.md).

## Patrols

```bash
nzw patrol https://example.org --max-pages 10
nzw patrol https://example.org --max-pages 10 --ai
nzw patrol --targets applications.toml --browser
```

A patrol remembers the application in `.nzw/memory`, so a later run compares against earlier observations and reports what changed. Models are set up in [Configuration](@/getting-started/configuration.md).

By default a patrol is deterministic on the model side: LLM escalation (`KommandantZwerg` and specialists) runs only when you pass `--ai` explicitly — an API key present in your shell environment alone never sends page evidence to a model. With `--ai`, a configured model route is still required. A patrol whose fetches fail is never reported as quiet, and a failed run does not overwrite previously retained healthy baseline or latest reports in memory.
