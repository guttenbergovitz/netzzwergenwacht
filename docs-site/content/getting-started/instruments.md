+++
title = "Diagnostic instruments"
description = "Optional tools that add browser, accessibility and performance evidence."
weight = 5
+++

The built-in HTTP and TLS collector needs nothing else. The rest is optional, and `nzw doctor` says what is available.

| Instrument | Adds | Needs |
| --- | --- | --- |
| Headless Chromium | Rendered DOM, request timeline, errors, geometry, Web Vitals observations | Chromium or Chrome, and Node.js 22 or newer |
| `axe-core` | Automated accessibility rules | `axe` binary |
| Lighthouse | Laboratory performance report | `lighthouse` binary |
| `vnu` | HTML conformance | `vnu` binary |
| `testssl.sh` | TLS enumeration | `testssl.sh` |

```bash
nzw check https://example.org --browser --axe --lighthouse
nzw check https://example.org --auto-instruments
```

`NZW_CHROMIUM_BIN`, `NZW_AXE_BIN`, `NZW_VNU_BIN` and `NZW_TESTSSL_BIN` point at a binary that is not on `PATH`.
