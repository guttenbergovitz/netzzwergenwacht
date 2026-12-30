# 0064. LLM provider authentication and OS keyring storage

## Status

Proposed

## Context

Today `src/credentials.rs` supports three credential sources for optional LLM providers:
`Environment(name)`, in-memory `Session` credentials pasted into the TUI launcher, and
`NotRequired` (for example local Ollama). Every restart requires pasting session keys again, and
there is no CLI workflow comparable to `opencode auth login`, `auth list`, `auth switch` or
`auth logout` to remember configured provider accounts and discovered models.

Two designs were considered:

1. **Plaintext JSON file** (such as `~/.local/share/opencode/auth.json` with `0o600` permissions).
   Simple on headless Linux and containers, but stores live API keys and refresh tokens in
   plaintext on disk where backups, dotfiles or local readers can expose them.
2. **OS keyring + non-secret profile file**, with explicit `command` and optional RFC 8628 Device
   Authorization Flow support. Secrets live in the platform credential store (macOS Keychain,
   Linux Secret Service, Windows Credential Manager); only non-secret account profiles (provider,
   endpoint, default model, credential source label and discovered model names) are written to
   TOML/JSON under user config.

NetzZwergenWacht's deterministic core must remain completely independent of LLM authentication.
Credential scope isolation (`CredentialScope { provider, base_url }`) must continue to prevent a
credential stored for one endpoint from being sent to a different `base_url`.

## Decision

1. **Keep secrets out of config and profile files.** Provider profiles store non-secret metadata
   only (account label, `ProviderKind`, normalised `base_url`, active/default model and cached
   catalogue names). Never write API keys, bearer tokens or OAuth refresh tokens to TOML/JSON
   profiles, reports, logs, events or Beads.
2. **Use the OS keyring as the default persistent secret backend** via a new `CredentialSource::Keyring`
   variant scoped to `(provider, base_url, account_label)`. `nzw doctor` reports keyring
   availability honestly (`available` / `unavailable`, never assuming persistence works).
3. **Add `nzw auth` commands matching familiar CLI ergonomics:**
   - `nzw auth login [provider] [--account <name>] [--method key|command|device]`
   - `nzw auth list [--format text|json]` (prints metadata and source labels only, never secrets)
   - `nzw auth switch <provider> <account>`
   - `nzw auth logout <provider> <account>`
   - Surface the same connect/list/disconnect flow in the TUI launcher and desktop Workbench.
4. **Support three explicit authentication methods:**
   - **`key`**: interactive masked prompt stored in the OS keyring.
   - **`command`**: user-configured command (for example a password manager CLI) returning the
     credential on stdout, never persisted to disk and run under explicit bounds.
   - **`device` (RFC 8628 Device Authorization Flow, optional)**: displays verification URL and
     user code, polls within an explicit timeout, and stores issued tokens in the OS keyring.
     Enabled only for providers or organisational gateways that officially support RFC 8628;
     consumer subscription tokens whose terms prohibit third-party tools must not be solicited.
5. **Honest headless / container fallback.** When no OS keyring daemon is available (for example
   Docker or non-interactive SSH), `nzw auth login --method key` fails clearly rather than silently
   falling back to plaintext disk storage. Operators use `Environment(name)`, `command` or
   in-memory `Session` credentials instead.
6. **Keep deterministic operation intact.** Missing or unconfigured LLM auth never blocks
   `nzw check`, `nzw scan`, offline report reading or deterministic analysers.

## Consequences

- **Easier:** developers and PMs connect a provider once on macOS/Windows/desktop Linux and reuse
  remembered accounts and model lists across restarts with the same day-to-day UX as `opencode auth`.
- **Safer:** API keys and tokens are not written as plaintext JSON files, `CredentialScope`
  isolation prevents accidental key forwarding across endpoints, and secrets stay out of backups
  and config repositories.
- **Harder / trade-offs:**
  - Adds an optional platform keyring dependency (to be reviewed with `task deny` and
    `task machete` when implemented).
  - Headless Linux / Docker environments without Secret Service must continue using environment
    variables, `command` or session input unless a separate, explicitly opted-in encrypted vault
    is designed later.
  - Device Flow (`RFC 8628`) requires per-provider client registration details and token refresh
    handling; keep it decoupled behind an explicit method flag rather than assuming every provider
    supports it.

## Status history

- 2026-12-30: Proposed following discussion comparing `nzw`'s `src/credentials.rs` model against
  `opencode auth` (`auth.json`, PKCE and RFC 8628 device flow). No code or dependencies added yet.
