+++
title = "Installation"
description = "Release binaries, building from source and Docker images."
weight = 2
+++

## Docker

Images are published per branch and version. `-slim` holds only `nzw`; the other variant also bundles Chromium, Node.js, `axe-core`, Lighthouse, `vnu` and `testssl.sh`.

```bash
docker run --rm guttenbergovitz/netzzwergenwacht:main-slim check https://example.org
docker run --rm --shm-size=1gb guttenbergovitz/netzzwergenwacht:main check --auto-instruments https://example.org
```

## From source

Needs Rust 1.100 or newer.

```bash
cargo install --git https://github.com/guttenbergovitz/netzzwergenwacht netzzwergenwacht --locked
```

## Release binaries

[GitHub releases](https://github.com/guttenbergovitz/netzzwergenwacht/releases) carry archives for Linux x86_64 and macOS arm64, each with a SHA-256 file. All releases so far are pre-releases and can be older than this handbook.

## Check the installation

```bash
nzw --version
nzw doctor
```
