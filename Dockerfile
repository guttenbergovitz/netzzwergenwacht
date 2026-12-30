# syntax=docker/dockerfile:1.7

ARG RUST_IMAGE=rust:1.100-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim

# ------------------------------------------------------------------------------
# Stage 1: Builder — compile the stripped release `nzw` binary
# ------------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS builder

ARG CARGO_BUILD_JOBS=default
ARG TARGETPLATFORM

WORKDIR /usr/src/netzzwergenwacht

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src

# Build only the engine binary (`nzw`), skipping the native desktop webview host.
# Per-platform cache IDs and `sharing=locked` prevent concurrent multi-arch BuildKit
# workers from racing inside `/usr/local/cargo/registry` (`File exists (os error 17)`).
RUN --mount=type=cache,id=cargo-registry-${TARGETPLATFORM},target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cargo-git-${TARGETPLATFORM},target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=cargo-target-${TARGETPLATFORM},target=/usr/src/netzzwergenwacht/target,sharing=locked \
    cargo build --release --locked --package netzzwergenwacht --bin nzw --jobs "${CARGO_BUILD_JOBS}" && \
    cp /usr/src/netzzwergenwacht/target/release/nzw /usr/local/bin/nzw

# ------------------------------------------------------------------------------
# Stage 2: Slim runtime — deterministic HTTP/TLS/DNS/HTML core, TUI, MCP, and AI
# ------------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS slim

ARG NZW_DEFAULT_URL=https://example.org
ARG NZW_ALLOW_PRIVATE=false

LABEL org.opencontainers.image.title="NetzZwergenWacht (slim)" \
      org.opencontainers.image.description="Evidence-driven external web quality and reliability auditing engine (deterministic core, TUI, MCP, and AI coordinator)" \
      org.opencontainers.image.source="https://github.com/guttenbergovitz/netzzwergenwacht" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        tini && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 nzw && \
    useradd --uid 10001 --gid 10001 --create-home --home-dir /home/nzw --shell /usr/sbin/nologin nzw && \
    mkdir -p /workspace/.nzw /etc/nzw && \
    printf '[policy]\nallow_private = %s\n' "${NZW_ALLOW_PRIVATE}" > /etc/nzw/nzw.toml && \
    chown -R nzw:nzw /workspace /home/nzw /etc/nzw

COPY --from=builder /usr/local/bin/nzw /usr/local/bin/nzw
COPY docker/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY docker/nzw.ollama.toml /etc/nzw/nzw.ollama.toml
RUN chmod +x /usr/local/bin/docker-entrypoint.sh && \
    chown nzw:nzw /etc/nzw/nzw.ollama.toml

ENV HOME=/home/nzw \
    TERM=xterm-256color \
    LANG=C.UTF-8 \
    NZW_CONFIG=/etc/nzw/nzw.toml \
    NZW_DEFAULT_URL=${NZW_DEFAULT_URL}

WORKDIR /workspace
VOLUME ["/workspace/.nzw"]
USER nzw:nzw

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["nzw", "--version"]

ENTRYPOINT ["/usr/bin/tini", "-s", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["doctor"]

# ------------------------------------------------------------------------------
# Stage 3: Full runtime — adds Level 2 instruments (Chromium, Node 22,
# Lighthouse, axe-core, ChromiumDriver, Nu HTML Checker vnu, and testssl.sh)
# ------------------------------------------------------------------------------
FROM slim AS full

USER root

LABEL org.opencontainers.image.title="NetzZwergenWacht (full)" \
      org.opencontainers.image.description="Evidence-driven external web quality and reliability auditing engine with Chromium, Node 22, Lighthouse, axe-core, vnu, and testssl.sh"

ARG VNU_RELEASE=latest

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        bash \
        bsdmainutils \
        chromium \
        chromium-driver \
        curl \
        default-jre-headless \
        dnsutils \
        fonts-liberation \
        fonts-noto-color-emoji \
        git \
        gnupg \
        openssl \
        procps && \
    curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && \
    apt-get install -y --no-install-recommends nodejs && \
    npm install --global --omit=dev lighthouse @axe-core/cli && \
    npm cache clean --force && \
    mkdir -p /opt/vnu && \
    curl -fsSL "https://github.com/validator/validator/releases/download/${VNU_RELEASE}/vnu.jar" -o /opt/vnu/vnu.jar && \
    printf '#!/bin/sh\nexec java -jar /opt/vnu/vnu.jar "$@"\n' > /usr/local/bin/vnu && \
    chmod +x /usr/local/bin/vnu && \
    git clone --depth 1 --branch 3.2 https://github.com/drwetter/testssl.sh.git /opt/testssl.sh && \
    rm -rf /opt/testssl.sh/.git && \
    ln -s /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh && \
    apt-get purge -y --auto-remove git gnupg && \
    rm -rf /var/lib/apt/lists/* /root/.npm /tmp/*

# Wrap `@axe-core/cli` so it automatically uses the system `chromedriver`.
# The Chromium sandbox stays enabled by default; `--no-sandbox` is passed only
# when the caller explicitly sets `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=1` (ADR 0006).
COPY docker/nzw-axe-wrapper.sh /usr/local/bin/nzw-axe-wrapper
RUN chmod +x /usr/local/bin/nzw-axe-wrapper

ENV NZW_CHROMIUM_BIN=/usr/bin/chromium \
    CHROME_PATH=/usr/bin/chromium \
    NZW_AXE_BIN=/usr/local/bin/nzw-axe-wrapper \
    NZW_VNU_BIN=/usr/local/bin/vnu \
    NZW_TESTSSL_BIN=/usr/local/bin/testssl.sh

USER nzw:nzw
