//! `nzw auth`: manage non-secret LLM provider account profiles (ADR 0064).

use std::process::ExitCode;

use netzzwergenwacht::auth::{
    AuthMethod, AuthProfile, AuthProfileStore, default_profiles_path, provider_slug,
};
use netzzwergenwacht::config::ProviderKind;

use super::args::{
    AuthAction, AuthArgs, AuthListFormat, AuthMethodArg, AuthProviderArg,
    EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_OK,
};
use super::output::stdout_writeln;

impl From<AuthProviderArg> for ProviderKind {
    fn from(value: AuthProviderArg) -> Self {
        match value {
            AuthProviderArg::Openai => Self::OpenAi,
            AuthProviderArg::Anthropic => Self::Anthropic,
            AuthProviderArg::Ollama => Self::Ollama,
        }
    }
}

impl From<AuthMethodArg> for AuthMethod {
    fn from(value: AuthMethodArg) -> Self {
        match value {
            AuthMethodArg::Key => Self::Key,
            AuthMethodArg::Command => Self::Command,
            AuthMethodArg::Device => Self::Device,
        }
    }
}

pub(crate) fn auth_command(args: AuthArgs) -> ExitCode {
    let Some(path) = args.profiles_file.or_else(default_profiles_path) else {
        eprintln!("auth error: could not resolve config directory (set XDG_CONFIG_HOME or HOME)");
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    };

    match args.action {
        AuthAction::Login {
            provider,
            account,
            method,
            base_url,
            model,
            env,
            command,
        } => login_command(
            &path,
            provider.into(),
            &account,
            method.into(),
            base_url,
            model,
            env,
            command,
        ),
        AuthAction::List { format } => list_command(&path, format),
        AuthAction::Switch { provider, account } => {
            switch_command(&path, provider.into(), &account)
        }
        AuthAction::Logout { provider, account } => {
            logout_command(&path, provider.into(), &account)
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Direct mapping of `nzw auth login` CLI flags"
)]
fn login_command(
    path: &std::path::Path,
    provider: ProviderKind,
    account: &str,
    method: AuthMethod,
    base_url: Option<String>,
    default_model: Option<String>,
    api_key_env: Option<String>,
    command: Option<String>,
) -> ExitCode {
    if method == AuthMethod::Device {
        eprintln!(
            "auth error: {}",
            netzzwergenwacht::auth::AuthError::DeviceFlowUnavailable
        );
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    }
    if method == AuthMethod::Key && api_key_env.is_none() && provider != ProviderKind::Ollama {
        eprintln!(
            "auth error: {}",
            netzzwergenwacht::auth::AuthError::KeyringUnavailable
        );
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    }

    let mut store = match AuthProfileStore::load(path) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("auth error: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    let profile = AuthProfile {
        provider,
        account: account.to_owned(),
        method,
        base_url,
        default_model,
        api_key_env,
        command,
        discovered_models: Vec::new(),
        active: true,
    };
    if let Err(err) = store.upsert(profile).and_then(|()| store.save(path)) {
        eprintln!("auth error: {err}");
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    }
    let _ = stdout_writeln(&format!(
        "Saved active auth profile `{}/{account}` (no secrets written to {}).",
        provider_slug(provider),
        path.display()
    ));
    ExitCode::from(EXIT_OK)
}

fn list_command(path: &std::path::Path, format: AuthListFormat) -> ExitCode {
    let store = match AuthProfileStore::load(path) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("auth error: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    match format {
        AuthListFormat::Json => match serde_json::to_string_pretty(&store) {
            Ok(json) => {
                let _ = stdout_writeln(&json);
                ExitCode::from(EXIT_OK)
            }
            Err(err) => {
                eprintln!("auth error: failed to serialise JSON: {err}");
                ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
            }
        },
        AuthListFormat::Text => {
            if store.profiles.is_empty() {
                let _ = stdout_writeln(&format!(
                    "No auth profiles configured in {}.",
                    path.display()
                ));
                return ExitCode::from(EXIT_OK);
            }
            for p in &store.profiles {
                let marker = if p.active { "*" } else { " " };
                let model = p.default_model.as_deref().unwrap_or("-");
                let endpoint = p.base_url.as_deref().unwrap_or("(default)");
                let _ = stdout_writeln(&format!(
                    "{marker} {}/{}  method={}  source={}  model={}  endpoint={}",
                    provider_slug(p.provider),
                    p.account,
                    p.method.as_str(),
                    p.source_label(),
                    model,
                    endpoint
                ));
            }
            ExitCode::from(EXIT_OK)
        }
    }
}

fn switch_command(path: &std::path::Path, provider: ProviderKind, account: &str) -> ExitCode {
    let mut store = match AuthProfileStore::load(path) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("auth error: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    if let Err(err) = store
        .switch_active(provider, account)
        .and_then(|()| store.save(path))
    {
        eprintln!("auth error: {err}");
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    }
    let _ = stdout_writeln(&format!(
        "Switched active `{}` account to `{account}`.",
        provider_slug(provider)
    ));
    ExitCode::from(EXIT_OK)
}

fn logout_command(path: &std::path::Path, provider: ProviderKind, account: &str) -> ExitCode {
    let mut store = match AuthProfileStore::load(path) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("auth error: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    if let Err(err) = store
        .remove(provider, account)
        .and_then(|_| store.save(path))
    {
        eprintln!("auth error: {err}");
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    }
    let _ = stdout_writeln(&format!(
        "Removed auth profile `{}/{account}`.",
        provider_slug(provider)
    ));
    ExitCode::from(EXIT_OK)
}
