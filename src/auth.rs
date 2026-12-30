//! Non-secret LLM provider account profiles and bounded command-based credential resolution
//! ([ADR 0064](../docs/adr/0064-llm-provider-auth-and-keyring-storage.md)).
//!
//! Secrets (API keys, bearer tokens and OAuth refresh tokens) are **never** stored in
//! `auth-profiles.toml`. `#[serde(deny_unknown_fields)]` rejects accidental secret fields on
//! load, and `save` writes owner-only (`0o600`) files atomically.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::adapters::run_bounded_command;
use crate::config::{ProviderKind, validate_endpoint};
use crate::credentials::SessionSecret;
use crate::persistence::write_file_atomic_private;

/// Upper bound on stored provider profiles.
pub const MAX_AUTH_PROFILES: usize = 64;

/// Upper bound on cached model identifiers stored per profile.
pub const MAX_DISCOVERED_MODELS: usize = 256;

/// Upper bound on `auth-profiles.toml` file size in bytes (1 MiB).
pub const MAX_PROFILES_FILE_BYTES: u64 = 1024 * 1024;

/// Default timeout for user-configured password-manager credential commands.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Authentication method recorded for a provider profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    /// API key read from an environment variable or (when wired) the OS keyring.
    Key,
    /// User-configured command printing the credential on stdout.
    Command,
    /// RFC 8628 Device Authorization Flow (optional; not yet implemented).
    Device,
}

impl AuthMethod {
    /// Short lowercase label matching CLI flags and JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Command => "command",
            Self::Device => "device",
        }
    }
}

/// Non-secret metadata for one configured LLM provider account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthProfile {
    /// Provider family (`openai`, `anthropic`, `ollama`).
    pub provider: ProviderKind,
    /// Operator-chosen account label (ASCII `[a-zA-Z0-9_-]`, 1–64 chars).
    pub account: String,
    /// Authentication method used by this profile.
    pub method: AuthMethod,
    /// Optional custom endpoint override (`https://` or loopback `http://`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Optional default model identifier for this account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model: Option<String>,
    /// Environment variable name holding the credential (`method = key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    /// Command printing the credential on stdout (`method = command`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Non-secret list of model identifiers discovered from the provider catalogue.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_models: Vec<String>,
    /// Whether this account is the active selection for `provider`.
    #[serde(default)]
    pub active: bool,
}

impl AuthProfile {
    /// Returns a human-readable credential source label that never exposes a secret.
    #[must_use]
    pub fn source_label(&self) -> String {
        match self.method {
            AuthMethod::Key => self.api_key_env.as_deref().map_or_else(
                || "keyring (unavailable)".to_owned(),
                |v| format!("env:{v}"),
            ),
            AuthMethod::Command => "command".to_owned(),
            AuthMethod::Device => "device (not implemented)".to_owned(),
        }
    }
}

/// Collection of non-secret provider profiles persisted in `auth-profiles.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthProfileStore {
    /// Stored provider profiles.
    pub profiles: Vec<AuthProfile>,
}

/// Errors produced when loading, validating, saving or resolving auth profiles.
#[derive(Debug)]
pub enum AuthError {
    /// Filesystem I/O failure.
    Io(String),
    /// Malformed or unexpected TOML (including forbidden secret fields).
    TomlParse(String),
    /// Failed to serialise profile store as TOML.
    TomlSerialise(String),
    /// Invalid account label.
    InvalidAccount(String),
    /// Invalid or forbidden custom endpoint URL.
    InvalidEndpoint(String),
    /// Invalid environment variable name.
    InvalidEnvVar(String),
    /// Command method configured without a command string.
    MissingCommand,
    /// Profile store exceeded [`MAX_AUTH_PROFILES`].
    TooManyProfiles,
    /// Requested `(provider, account)` profile does not exist.
    ProfileNotFound {
        /// Provider family name.
        provider: String,
        /// Account label.
        account: String,
    },
    /// OS keyring storage is not yet wired in this build.
    KeyringUnavailable,
    /// RFC 8628 Device Flow is not yet implemented in this build.
    DeviceFlowUnavailable,
    /// Credential helper command failed or returned empty output.
    CommandFailed(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "auth profile I/O error: {msg}"),
            Self::TomlParse(msg) => write!(f, "invalid auth profile file: {msg}"),
            Self::TomlSerialise(msg) => write!(f, "failed to serialise auth profiles: {msg}"),
            Self::InvalidAccount(msg) => write!(f, "invalid account label: {msg}"),
            Self::InvalidEndpoint(msg) => write!(f, "invalid provider endpoint: {msg}"),
            Self::InvalidEnvVar(msg) => write!(f, "invalid environment variable name: {msg}"),
            Self::MissingCommand => write!(f, "--command is required when --method command"),
            Self::TooManyProfiles => {
                write!(f, "auth profile store exceeds limit of {MAX_AUTH_PROFILES}")
            }
            Self::ProfileNotFound { provider, account } => {
                write!(f, "auth profile `{provider}/{account}` not found")
            }
            Self::KeyringUnavailable => write!(
                f,
                "OS keyring backend is not yet wired in this build; pass --env <VAR> or --method command instead (plaintext disk storage is refused per ADR 0064)"
            ),
            Self::DeviceFlowUnavailable => write!(
                f,
                "RFC 8628 device flow is not yet implemented in this build (ADR 0064)"
            ),
            Self::CommandFailed(msg) => write!(f, "credential command failed: {msg}"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Returns the default user config path for non-secret auth profiles.
#[must_use]
pub fn default_profiles_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(
            PathBuf::from(xdg)
                .join("netzzwergenwacht")
                .join("auth-profiles.toml"),
        );
    }
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("netzzwergenwacht")
                .join("auth-profiles.toml")
        })
}

/// Validates an account label (`1..=64` ASCII `[a-zA-Z0-9_-]`).
///
/// # Errors
///
/// Returns [`AuthError::InvalidAccount`] when empty, too long, or containing disallowed characters.
pub fn validate_account_name(name: &str) -> Result<(), AuthError> {
    if name.is_empty() || name.len() > 64 {
        return Err(AuthError::InvalidAccount(
            "must be 1–64 ASCII characters".to_owned(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AuthError::InvalidAccount(
            "may contain only ASCII letters, digits, '-' and '_'".to_owned(),
        ));
    }
    Ok(())
}

/// Validates an environment variable name (`1..=64` ASCII `[A-Z0-9_]`, not starting with a digit).
///
/// # Errors
///
/// Returns [`AuthError::InvalidEnvVar`] when the name is malformed.
pub fn validate_env_var_name(name: &str) -> Result<(), AuthError> {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return Err(AuthError::InvalidEnvVar("must not be empty".to_owned()));
    };
    if name.len() > 64 || !(first.is_ascii_uppercase() || first == b'_') {
        return Err(AuthError::InvalidEnvVar(
            "must start with A–Z or '_' and be at most 64 characters".to_owned(),
        ));
    }
    if !bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
        return Err(AuthError::InvalidEnvVar(
            "may contain only A–Z, 0–9 and '_'".to_owned(),
        ));
    }
    Ok(())
}

/// Returns the canonical lowercase slug for `provider`.
#[must_use]
pub const fn provider_slug(provider: ProviderKind) -> &'static str {
    match provider {
        ProviderKind::OpenAi => "openai",
        ProviderKind::Anthropic => "anthropic",
        ProviderKind::Ollama => "ollama",
    }
}

/// Validates all invariants on `profile` before storing or returning it.
///
/// # Errors
///
/// Returns [`AuthError`] if account, endpoint, environment variable, or method fields are invalid.
pub fn validate_profile(profile: &AuthProfile) -> Result<(), AuthError> {
    validate_account_name(&profile.account)?;
    if let Some(url) = profile.base_url.as_deref() {
        validate_endpoint("auth.base_url", url)
            .map_err(|err| AuthError::InvalidEndpoint(err.to_string()))?;
    }
    if let Some(env) = profile.api_key_env.as_deref() {
        validate_env_var_name(env)?;
    }
    if profile.method == AuthMethod::Command
        && profile
            .command
            .as_deref()
            .is_none_or(|cmd| cmd.trim().is_empty())
    {
        return Err(AuthError::MissingCommand);
    }
    Ok(())
}

impl AuthProfileStore {
    /// Loads profiles from `path`. A missing file returns an empty store.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] when the file exceeds [`MAX_PROFILES_FILE_BYTES`], cannot be read,
    /// contains malformed TOML or forbidden secret fields, or violates profile invariants.
    pub fn load(path: &Path) -> Result<Self, AuthError> {
        let metadata = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(AuthError::Io(err.to_string())),
        };
        if metadata.len() > MAX_PROFILES_FILE_BYTES {
            return Err(AuthError::Io(format!(
                "file exceeds {MAX_PROFILES_FILE_BYTES} bytes limit"
            )));
        }
        let raw = std::fs::read_to_string(path).map_err(|err| AuthError::Io(err.to_string()))?;
        let store: Self =
            toml::from_str(&raw).map_err(|err| AuthError::TomlParse(err.to_string()))?;
        if store.profiles.len() > MAX_AUTH_PROFILES {
            return Err(AuthError::TooManyProfiles);
        }
        for profile in &store.profiles {
            validate_profile(profile)?;
        }
        Ok(store)
    }

    /// Writes profiles atomically with owner-only (`0o600`) Unix permissions.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] when serialisation or disk persistence fails.
    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        let content = toml::to_string_pretty(self)
            .map_err(|err| AuthError::TomlSerialise(err.to_string()))?;
        write_file_atomic_private(path, content.as_bytes())
            .map_err(|err| AuthError::Io(err.to_string()))
    }

    /// Inserts or replaces `(profile.provider, profile.account)` and activates it for that
    /// provider.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if validation fails or adding a new entry exceeds
    /// [`MAX_AUTH_PROFILES`].
    pub fn upsert(&mut self, mut profile: AuthProfile) -> Result<(), AuthError> {
        validate_profile(&profile)?;
        profile.discovered_models.truncate(MAX_DISCOVERED_MODELS);
        profile.active = true;

        let existing_idx = self
            .profiles
            .iter()
            .position(|p| p.provider == profile.provider && p.account == profile.account);
        if existing_idx.is_none() && self.profiles.len() >= MAX_AUTH_PROFILES {
            return Err(AuthError::TooManyProfiles);
        }
        for entry in &mut self.profiles {
            if entry.provider == profile.provider {
                entry.active = false;
            }
        }
        if let Some(idx) = existing_idx {
            self.profiles[idx] = profile;
        } else {
            self.profiles.push(profile);
        }
        Ok(())
    }

    /// Marks `(provider, account)` as the active account for `provider`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::ProfileNotFound`] if no matching profile exists.
    pub fn switch_active(
        &mut self,
        provider: ProviderKind,
        account: &str,
    ) -> Result<(), AuthError> {
        if !self
            .profiles
            .iter()
            .any(|p| p.provider == provider && p.account == account)
        {
            return Err(AuthError::ProfileNotFound {
                provider: provider_slug(provider).to_owned(),
                account: account.to_owned(),
            });
        }
        for entry in &mut self.profiles {
            if entry.provider == provider {
                entry.active = entry.account == account;
            }
        }
        Ok(())
    }

    /// Removes `(provider, account)` and promotes the first remaining account for that provider
    /// if the removed entry was active.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::ProfileNotFound`] if no matching profile exists.
    pub fn remove(
        &mut self,
        provider: ProviderKind,
        account: &str,
    ) -> Result<AuthProfile, AuthError> {
        let Some(idx) = self
            .profiles
            .iter()
            .position(|p| p.provider == provider && p.account == account)
        else {
            return Err(AuthError::ProfileNotFound {
                provider: provider_slug(provider).to_owned(),
                account: account.to_owned(),
            });
        };
        let removed = self.profiles.remove(idx);
        if removed.active
            && let Some(next) = self.profiles.iter_mut().find(|p| p.provider == provider)
        {
            next.active = true;
        }
        Ok(removed)
    }

    /// Returns the active profile for `provider`, if any.
    #[must_use]
    pub fn active_for(&self, provider: ProviderKind) -> Option<&AuthProfile> {
        self.profiles
            .iter()
            .find(|p| p.provider == provider && p.active)
    }
}

/// Runs a user-configured credential command without a shell and wraps stdout in a
/// [`SessionSecret`].
///
/// The command string is split on ASCII whitespace (no shell expansion or piping).
///
/// # Errors
///
/// Returns [`AuthError::CommandFailed`] if the command is empty, times out, fails, or returns
/// an empty credential.
pub async fn resolve_command_credential(
    command_line: &str,
    timeout: Duration,
) -> Result<SessionSecret, AuthError> {
    let mut parts = command_line.split_whitespace();
    let Some(program) = parts.next() else {
        return Err(AuthError::MissingCommand);
    };
    let mut cmd = Command::new(program);
    cmd.args(parts);
    let stdout = run_bounded_command("auth credential command", &mut cmd, timeout)
        .await
        .map_err(|err| AuthError::CommandFailed(err.to_string()))?;
    let secret = stdout.trim_end_matches(['\r', '\n']);
    SessionSecret::new(secret).map_err(|err| AuthError::CommandFailed(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("nzw-auth-test-{name}-{nanos}.toml"))
    }

    #[test]
    fn roundtrips_profiles_and_manages_active_switch_and_logout() {
        let path = temp_path("roundtrip");
        let mut store = AuthProfileStore::default();
        store
            .upsert(AuthProfile {
                provider: ProviderKind::OpenAi,
                account: "work".to_owned(),
                method: AuthMethod::Key,
                base_url: None,
                default_model: Some("gpt-4o-mini".to_owned()),
                api_key_env: Some("OPENAI_WORK_KEY".to_owned()),
                command: None,
                discovered_models: vec!["gpt-4o-mini".to_owned()],
                active: false,
            })
            .unwrap();
        store
            .upsert(AuthProfile {
                provider: ProviderKind::OpenAi,
                account: "personal".to_owned(),
                method: AuthMethod::Command,
                base_url: Some("https://api.example.org/v1".to_owned()),
                default_model: None,
                api_key_env: None,
                command: Some("pass show openai".to_owned()),
                discovered_models: Vec::new(),
                active: false,
            })
            .unwrap();

        assert_eq!(
            store
                .active_for(ProviderKind::OpenAi)
                .map(|p| p.account.as_str()),
            Some("personal")
        );
        store.switch_active(ProviderKind::OpenAi, "work").unwrap();
        store.save(&path).unwrap();

        let reloaded = AuthProfileStore::load(&path).unwrap();
        assert_eq!(
            reloaded
                .active_for(ProviderKind::OpenAi)
                .map(|p| p.account.as_str()),
            Some("work")
        );
        assert_eq!(reloaded.profiles.len(), 2);

        let mut mutable = reloaded;
        let removed = mutable.remove(ProviderKind::OpenAi, "work").unwrap();
        assert_eq!(removed.account, "work");
        assert_eq!(
            mutable
                .active_for(ProviderKind::OpenAi)
                .map(|p| p.account.as_str()),
            Some("personal")
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rejects_secret_fields_invalid_accounts_and_non_loopback_http_endpoints() {
        let path = temp_path("secret-reject");
        std::fs::write(
            &path,
            "[[profiles]]\nprovider = \"openai\"\naccount = \"work\"\nmethod = \"key\"\napi_key = \"sk-should-fail\"\n",
        )
        .unwrap();
        assert!(matches!(
            AuthProfileStore::load(&path),
            Err(AuthError::TomlParse(_))
        ));
        let _ = std::fs::remove_file(&path);

        assert!(validate_account_name("../evil").is_err());
        assert!(validate_account_name("").is_err());
        assert!(validate_env_var_name("1BAD").is_err());
        assert!(validate_env_var_name("lower_var").is_err());

        let mut store = AuthProfileStore::default();
        let bad_endpoint = AuthProfile {
            provider: ProviderKind::OpenAi,
            account: "bad".to_owned(),
            method: AuthMethod::Key,
            base_url: Some("http://api.example.org/v1".to_owned()),
            default_model: None,
            api_key_env: Some("TEST_KEY".to_owned()),
            command: None,
            discovered_models: Vec::new(),
            active: false,
        };
        assert!(matches!(
            store.upsert(bad_endpoint),
            Err(AuthError::InvalidEndpoint(_))
        ));
    }

    #[test]
    fn enforces_max_profiles_cap() {
        let mut store = AuthProfileStore::default();
        for idx in 0..MAX_AUTH_PROFILES {
            store
                .upsert(AuthProfile {
                    provider: ProviderKind::Ollama,
                    account: format!("acc-{idx:02}"),
                    method: AuthMethod::Key,
                    base_url: None,
                    default_model: None,
                    api_key_env: Some("OLLAMA_KEY".to_owned()),
                    command: None,
                    discovered_models: Vec::new(),
                    active: false,
                })
                .unwrap();
        }
        let overflow = AuthProfile {
            provider: ProviderKind::Ollama,
            account: "acc-overflow".to_owned(),
            method: AuthMethod::Key,
            base_url: None,
            default_model: None,
            api_key_env: Some("OLLAMA_KEY".to_owned()),
            command: None,
            discovered_models: Vec::new(),
            active: false,
        };
        assert!(matches!(
            store.upsert(overflow),
            Err(AuthError::TooManyProfiles)
        ));
    }
}
