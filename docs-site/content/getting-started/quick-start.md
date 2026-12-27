+++
title = "Quick start"
description = "A first audit, a first scan and where the results go."
weight = 3
+++

## Audit one page

```bash
nzw check https://example.org
```

The command exits with `1` when the quality gate fails. By default any finding of severity low or higher fails it; see [Exit codes](@/reference/exit-codes.md).

## Scan an application

```bash
nzw scan https://example.org --max-pages 50
```

A scan follows same-origin links within explicit page, depth and time bounds, and reports how much of what it discovered it actually analysed.

## Explore the result

Runs are recorded in `.nzw/evidence` in the current directory.

```bash
nzw tui
```

## Audit a local server

Loopback and private addresses are refused unless you say so:

```bash
nzw check http://127.0.0.1:3000 --allow-private
```
