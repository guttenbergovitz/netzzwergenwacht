+++
title = "Installation"
description = "Docker images, Compose profiles, building from source, release binaries, optional runtime dependencies and verifying your setup with nzw doctor."
weight = 2
+++

You can run NetzZwergenWacht as a container image, build it from source with Cargo or download a pre-release archive. Only the built-in HTTP and TLS collector works with zero extra tools; browser and external instrument collectors are opt-in.

## Docker

Two image variants are published per branch and release tag:

| Image variant | Contents | Typical use |
| --- | --- | --- |
| `guttenbergovitz/netzzwergenwacht:main-slim` | `nzw` binary, root certificates and `tini` only | Fast deterministic Level 1 audits, `diff`, `verify`, `probe`, `evidence verify` and MCP serving |
| `guttenbergovitz/netzzwergenwacht:main` (`full`) | Everything in `slim`, plus headless Chromium, Node.js 22, `@axe-core/cli`, Lighthouse, Nu HTML Checker (`vnu`) and `testssl.sh` | Full Level 1, Level 2 and Level 3 audits out of the box |

```bash
# Deterministic HTTP/TLS audit (slim image)
docker run --rm guttenbergovitz/netzzwergenwacht:main-slim check https://example.org

# Full audit with browser and external instruments (full image)
docker run --rm --shm-size=1gb guttenbergovitz/netzzwergenwacht:main \
  check --auto-instruments https://example.org
```

Pass `--shm-size=1gb` (or larger) when running Chromium inside Docker so `/dev/shm` does not exhaust shared memory on complex pages.

### Browser sandbox in containers

Chromium runs with its sandbox **enabled by default** (`NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=0`). Do not set `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=1` on a workstation or in normal deployments. If a restricted container environment cannot start Chromium with the sandbox enabled, `nzw doctor` emits an explicit warning whenever `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=1` is active.

The Docker CI workflow includes a non-blocking smoke probe verifying whether Chromium starts with the sandbox enabled under Compose constraints. Check workflow annotations before changing container flags.

### Docker Compose profiles

From a repository checkout, `docker-compose.yml` provides profile-driven setups:

```bash
# Run an audit against a target URL
URL=https://example.org docker compose run --rm nzw check --auto-instruments

# Build a custom image with a baked default target and private-network policy
docker build --target full \
  --build-arg NZW_DEFAULT_URL=http://pruefstand:8080/healthy.html \
  --build-arg NZW_ALLOW_PRIVATE=true \
  -t netzzwergenwacht:custom .

# Run the Level 2/3 suite against the containerised Zwergenprüfstand fixture server
task docker:test

# Interactive TUI or local Ollama investigation via Compose profiles
task docker:tui URL=https://example.org
task docker:ai MODEL=qwen2.5-coder:7b
```

## Build from source

Requirements:

- **Rust 1.100 or newer** (workspace edition `2024`, pinned in `rust-toolchain.toml`).
- **Node.js 22 or newer** — *only* if you use browser-backed collectors (Node 22 provides built-in `WebSocket` and `fetch` for the CDP harness; no npm packages are required).
- **Chromium or Google Chrome** — *only* for browser-backed collectors.
- **Platform webview libraries** — *only* for the early-alpha desktop Workbench (`nzw-desktop`: WKWebView on macOS, WebView2 on Windows, WebKitGTK on Linux). `nzw-desktop` is intentionally outside default Cargo workspace members and is checked explicitly with `task desktop:check`.

Install `nzw` directly from Git:

```bash
cargo install --git https://github.com/guttenbergovitz/netzzwergenwacht netzzwergenwacht --locked
```

Or build from a local clone:

```bash
git clone https://github.com/guttenbergovitz/netzzwergenwacht.git
cd netzzwergenwacht
task setup        # fetches dependencies and builds (runs no audits)
task install      # runs: cargo install --path . --locked
```

Remove a Cargo-installed binary with `task uninstall` (`cargo uninstall netzzwergenwacht`).

## Release binaries

[GitHub releases](https://github.com/guttenbergovitz/netzzwergenwacht/releases) provide archives for:

- Linux `x86_64`
- macOS `arm64`

Each archive ships with a `.sha256` checksum file. Verify the archive before extracting:

```bash
sha256sum -c nzw-*.tar.gz.sha256   # Linux
shasum -a 256 -c nzw-*.tar.gz.sha256  # macOS
```

All published releases so far are pre-releases (`-alpha.N`) and may lag behind `develop`.

## Optional runtime tools

| Tool | Required for | Env override |
| --- | --- | --- |
| Chromium / Chrome | `--browser`, `--strategy rendered` | `NZW_CHROMIUM_BIN` |
| Node.js 22+ | Running the built-in CDP harness | Resolved from `PATH` |
| `axe` (`@axe-core/cli`) | `--axe` | `NZW_AXE_BIN` |
| `lighthouse` | `--lighthouse` | Resolved from `PATH` |
| `vnu` (Nu HTML Checker) | HTML conformance checks | `NZW_VNU_BIN` |
| `testssl.sh` | TLS protocol and cipher enumeration | `NZW_TESTSSL_BIN` |

See [Diagnostic instruments](@/getting-started/instruments.md) for what each tool adds and the egress limits that apply under `PublicOnly`.

## Check the installation

```bash
nzw --version
nzw doctor
```

`nzw doctor` inspects `nzw`, terminal capabilities, Rust (when relevant), Chromium (including any `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=1` warning), Node.js, `axe`, `lighthouse`, `vnu`, `testssl.sh`, resolved configuration, model routing credential *sources* (never values) and patrol memory directory status.

Each check reports `ready`, `optional`, `missing` or `unsupported`, with a concrete hint whenever a check blocks a requested mode.
