+++
title = "Introduction"
description = "What NetzZwergenWacht does and what it does not do."
weight = 1
+++

NetzZwergenWacht audits a web application from the outside, as a visitor sees it. It records what it observed, evaluates that evidence with deterministic rules and reports each finding with the evidence behind it. A language model is optional and only used for investigations and patrol summaries.

## The brigade

The rules are grouped into competencies, each owned by one of *Die Zwergenbrigade*: NetzZwerg, SicherheitsZwerg, LeistungsZwerg, StrukturZwerg, ZugänglichkeitsZwerg, SuchZwerg, InhaltsZwerg, GestaltungsZwerg, BrowserZwerg, DokumentationsZwerg and KommandantZwerg.

## Ways to use it

| Interface | For | Guide |
| --- | --- | --- |
| Command line `nzw` | Single audits, scans, scripts and CI | [Command line](@/user-guide/command-line.md) |
| Zwergenleitstand | Exploring a run in the terminal | [Terminal workbench](@/user-guide/terminal-workbench.md) |
| Desktop workbench | Product owners and engineers who need a decision | [Desktop workbench](@/user-guide/desktop-workbench.md) |
| MCP server | Coding agents | [MCP for agents](@/user-guide/mcp.md) |

## What it does not do

- There is no 0 to 100 score.
- Automated accessibility checks are not proof of WCAG or European Accessibility Act compliance.
- It is not a penetration test.
- It does not modify the application it audits.
- A check that could not run is never reported as passed.
