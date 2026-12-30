+++
title = "LLM provider authentication"
description = "Manage non-secret provider account profiles with nzw auth (ADR 0064), connect OpenAI, Anthropic, Ollama, OpenCode Go, Kimi, Google AI Studio or Vertex AI, and know what stays planned."
weight = 9
+++

Language models are optional in NetzZwergenWacht. Deterministic audits (`check`, `scan`, `batch`, `diff`, `verify`, `probe`, `evidence verify` and MCP inspection) never require credentials.

When you opt in to `nzw investigate` or `nzw patrol --ai`, `nzw auth` (`ADR 0064`) provides remembered non-secret account profiles without storing plaintext API keys in a JSON file on disk.

## Design principle: no plaintext `auth.json`

Unlike tools that save live API keys and refresh tokens in plaintext `~/.local/share/.../auth.json`, NetzZwergenWacht stores **only non-secret metadata** in `auth-profiles.toml` (written atomically with mode `0o600`):

- Provider family (`openai`, `anthropic` or `ollama`)
- Account label (ASCII letters, digits, `-` and `_`, up to `64` profiles)
- Optional custom `base_url` (`https://` or loopback `http://` only)
- Optional default `model`
- Credential source label (`--env <VAR>` name or `--command <CMD>`)

API keys, bearer tokens and refresh tokens are **never** written to `auth-profiles.toml`, reports, logs, events or Beads.

## Commands

```bash
# Register an account backed by an environment variable
nzw auth login openai --account work --method key --env OPENAI_API_KEY --model gpt-4o-mini

# Register an account backed by a credential command (no shell expansion)
nzw auth login openai --account vertex --method command \
  --base-url "https://REGION-aiplatform.googleapis.com/v1beta1/projects/PROJECT/locations/REGION/endpoints/openapi" \
  --command "gcloud auth print-access-token"

# Local Ollama (no credential required)
nzw auth login ollama --account local --method key --model qwen2.5-coder:7b

# List saved profiles (metadata only, never secrets)
nzw auth list
nzw auth list --format json

# Switch the active account for a provider
nzw auth switch openai work

# Remove a saved profile
nzw auth logout openai work
```

Pass `--profiles-file <path>` on any `nzw auth` subcommand to use an explicit profile file instead of the default location.

## What is implemented vs planned (`ADR 0064`)

| Capability | Status today |
| --- | --- |
| `auth-profiles.toml` (`0o600` atomic writes, `deny_unknown_fields`, max `64` profiles) | **Implemented** |
| `nzw auth login/list/switch/logout` CLI | **Implemented** |
| `--method key --env <VAR>` (env-backed profile) | **Implemented** |
| `--method command --command <CMD>` (direct argv execution, no shell expansion) | **Implemented** |
| `RigCompletionProvider::from_auth_profile` & strict `is_opencode_host` header routing | **Implemented** |
| OS keyring storage (`--method key` without `--env`) | **Planned** — fails clearly today rather than falling back to plaintext disk storage |
| `nzw doctor` keyring availability check | **Planned** |
| Optional RFC 8628 Device Authorization Flow (`--method device`) | **Planned** — refused honestly today (`DeviceFlowUnavailable`) |

## Supported provider endpoints

OpenAI-compatible providers work through `--provider openai` plus `--base-url`:

| Provider | Base URL | Notes |
| --- | --- | --- |
| OpenAI | default | Uses `NZW_LLM_API_KEY`, `OPENCODE_API_KEY` or `OPENAI_API_KEY` |
| Anthropic | default | Use `anthropic` provider family |
| Ollama (local) | `http://127.0.0.1:11434` (default) | Loopback `http://` allowed; no API key required |
| OpenCode Zen | `https://opencode.ai/zen/v1` or `https://opencode.ai/inference/openai/v1` | Sends `x-opencode-session` (`OPENCODE_SESSION_ID` or `ses_nzw_<pid>`) on discovery/probe |
| OpenCode Go | `https://opencode.ai/inference/go/openai/v1` (or legacy `https://opencode.ai/zen/go/v1`) | Automatically uses `OPENCODE_GO` wire config and `x-opencode-session`; matched strictly via parsed host (`is_opencode_host`) |
| Kimi (Moonshot) | `https://api.moonshot.ai/v1` (or `.cn/v1`) | OpenAI-compatible API key via `--env` |
| Google AI Studio | `https://generativelanguage.googleapis.com/v1beta/openai/` | Use `GEMINI_API_KEY` via `--env` |
| Google Vertex AI | Regional OpenAI-compatible endpoint | Use `--method command` with `gcloud auth print-access-token` |

### Note on consumer Google subscriptions

Consumer web subscriptions (such as Google One AI / Gemini web plans) do not issue third-party API keys for CLI tools. Use an API key from **Google AI Studio** (`GEMINI_API_KEY`) or authenticate via **Vertex AI** (`gcloud auth print-access-token`).

## Credential scoping and safety

- `CredentialScope { provider, base_url }` prevents a key configured for one endpoint from being sent to a different `base_url`.
- `nzw auth login --method key` without `--env` (for non-Ollama providers) refuses cleanly until OS keyring storage is implemented — it never silently writes a key to disk.
- Custom endpoints must use `https://` or loopback `http://`. Non-loopback plain `http://` endpoints are rejected.
- Subprocesses (Chromium, Lighthouse, `axe`, `vnu`, `testssl.sh`) never inherit LLM environment variables.

See [Configuration](@/getting-started/configuration.md) for `[models]` routing inside `nzw.toml` and [Security and privacy](@/user-guide/security-and-privacy.md) for what leaves your network.
