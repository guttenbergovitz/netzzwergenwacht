//! `nzw check`: single-page deterministic audit.

use netzzwergenwacht::analysis::{self};
use netzzwergenwacht::config::{self, AppConfig, PolicyConfig};
use netzzwergenwacht::domain::{AuditTarget, TargetPolicy};
use netzzwergenwacht::events::DiagnosticRunMode;
use netzzwergenwacht::persistence::{self};
use netzzwergenwacht::tui::TuiStartupOptions;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use super::args::{CheckArgs, EXIT_COLLECTION_OR_INPUT_ERROR, FailOnSeverity, OutputFormat};
use super::exit::exit_code_for_report;
use super::output::emit_audit_output;
use super::tui::{load_tui_config, run_tui_cmd};

#[derive(Debug, Clone)]
pub(crate) struct AdapterOptions {
    pub(crate) requested:
        std::collections::BTreeSet<netzzwergenwacht::adapters::DiagnosticInstrument>,
    pub(crate) auto_instruments: bool,
}

impl AdapterOptions {
    fn from_flags(lighthouse: bool, browser: bool, axe: bool) -> Self {
        use netzzwergenwacht::adapters::DiagnosticInstrument;
        let mut requested = std::collections::BTreeSet::new();
        if lighthouse {
            requested.insert(DiagnosticInstrument::Lighthouse);
        }
        if browser {
            requested.insert(DiagnosticInstrument::Browser);
        }
        if axe {
            requested.insert(DiagnosticInstrument::Axe);
        }
        Self {
            requested,
            auto_instruments: false,
        }
    }

    const fn with_auto(mut self, auto_instruments: bool) -> Self {
        self.auto_instruments = auto_instruments;
        self
    }
}

/// Applies CLI budget overrides to the configured execution budget.
pub(crate) fn budget_with_overrides(
    app_cfg: &AppConfig,
    timeout_secs: Option<u64>,
    audit_timeout_secs: Option<u64>,
    max_redirects: Option<usize>,
) -> netzzwergenwacht::domain::ExecutionBudget {
    let mut budget = app_cfg.execution_budget();
    if let Some(secs) = timeout_secs {
        budget.http_timeout = Duration::from_secs(secs.max(1));
    }
    if let Some(secs) = audit_timeout_secs {
        budget.audit_timeout = Duration::from_secs(secs.max(1));
    }
    if let Some(hops) = max_redirects {
        budget.max_redirects = hops;
    }
    budget
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_check(
    url: &str,
    config_path: Option<&Path>,
    profile_path: Option<&Path>,
    format: OutputFormat,
    output: Option<&Path>,
    allow_private: bool,
    timeout_secs: Option<u64>,
    audit_timeout_secs: Option<u64>,
    max_redirects: Option<usize>,
    fail_on: Option<FailOnSeverity>,
    history: Option<&Path>,
    adapters: AdapterOptions,
    ai: bool,
) -> ExitCode {
    let app_cfg = match load_optional_config(config_path) {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };
    let quality_profile = match load_optional_profile(profile_path) {
        Ok(prof) => prof,
        Err(code) => return code,
    };
    let policy_cfg = merge_policy(&app_cfg.policy, allow_private, fail_on);
    let target_pol = if policy_cfg.allow_private {
        TargetPolicy::AllowPrivate
    } else {
        TargetPolicy::PublicOnly
    };
    let target = match AuditTarget::parse(url, target_pol) {
        Ok(target) => target,
        Err(err) => {
            eprintln!("invalid target: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };

    let budget = budget_with_overrides(&app_cfg, timeout_secs, audit_timeout_secs, max_redirects);

    let mut report = netzzwergenwacht::orchestration::execute_check(
        &netzzwergenwacht::orchestration::CheckExecutionRequest {
            target: target.clone(),
            budget,
            policy: target_pol,
            caa_doh_endpoint: app_cfg.dns.caa_doh_endpoint.clone(),
            requested_instruments: adapters.requested,
            auto_instruments: adapters.auto_instruments,
            check_external: policy_cfg.external_link_checks,
        },
    )
    .await;

    let default_store = netzzwergenwacht::orchestration::default_evidence_db_path(None);
    let check_run_id = format!("check-{}", report.captured_at_unix_secs);
    let _ =
        netzzwergenwacht::orchestration::persist_audit_run(&default_store, &check_run_id, &report)
            .await;

    if let Some(history_path) = history
        && let Err(code) = persist_check_history(history_path, &report).await
    {
        return code;
    }

    let eval = config::evaluate_policy(&report, &policy_cfg);
    let assessment =
        netzzwergenwacht::analysis::profile::assess_with_profile(&report, quality_profile.as_ref());
    let code = exit_code_for_report(&report, &eval);

    if ai {
        report.ai_synthesis = run_optional_ai(&report).await;
    }

    emit_audit_output(&report, &eval, &assessment, format, output, code)
}

pub(crate) fn load_optional_profile(
    profile_path: Option<&Path>,
) -> Result<Option<netzzwergenwacht::analysis::profile::ApplicationQualityProfile>, ExitCode> {
    let Some(path) = profile_path else {
        return Ok(None);
    };
    netzzwergenwacht::analysis::profile::ApplicationQualityProfile::from_path(path)
        .map(Some)
        .map_err(|err| {
            eprintln!("invalid quality profile {}: {err}", path.display());
            ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
        })
}

pub(crate) async fn persist_check_history(
    history_path: &Path,
    report: &analysis::AuditReport,
) -> Result<(), ExitCode> {
    if let Err(err) = persistence::append_report(history_path, report) {
        eprintln!(
            "failed to append audit history to {}: {err}",
            history_path.display()
        );
        return Err(ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR));
    }
    let store_path = history_path.with_extension("evidence.db");
    if let Ok(store) = netzzwergenwacht::evidence_store::EvidenceStore::open(&store_path).await {
        let run_id = format!("check-{}", report.captured_at_unix_secs);
        let _ = store
            .record_audit_report(
                &run_id,
                report.target.as_str(),
                report,
                report.captured_at_unix_secs,
            )
            .await;
    }
    Ok(())
}

pub(crate) async fn run_optional_ai(
    report: &analysis::AuditReport,
) -> Option<netzzwergenwacht::intelligence::AiSynthesis> {
    let provider = match netzzwergenwacht::intelligence::OpenAiCompatibleProvider::from_env() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("KommandantZwerg skipped: {err}");
            return None;
        }
    };
    let budget = netzzwergenwacht::intelligence::LlmBudget::default();
    match netzzwergenwacht::intelligence::synthesise(report, &provider, &budget).await {
        Ok(syn) => Some(syn),
        Err(err) => {
            eprintln!("KommandantZwerg failed: {err}");
            None
        }
    }
}

pub(crate) fn load_optional_config(path: Option<&Path>) -> Result<AppConfig, ExitCode> {
    let Some(path) = path else {
        return Ok(AppConfig::default());
    };
    AppConfig::from_toml_file(path).map_err(|err| {
        eprintln!("failed to load config {}: {err}", path.display());
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    })
}

pub(crate) fn merge_policy(
    base: &PolicyConfig,
    allow_private_flag: bool,
    fail_on: Option<FailOnSeverity>,
) -> PolicyConfig {
    let mut merged = base.clone();
    if allow_private_flag {
        merged.allow_private = true;
    }
    if let Some(sev) = fail_on {
        merged.fail_on_severity = Some(sev.into());
    }
    merged
}

pub(crate) async fn check_command(args: CheckArgs) -> ExitCode {
    let CheckArgs {
        url,
        config: config_path,
        profile: profile_path,
        format,
        output,
        allow_private,
        timeout_secs,
        audit_timeout_secs,
        max_redirects,
        fail_on,
        history,
        lighthouse,
        browser,
        axe,
        auto_instruments,
        ai,
        tui: use_tui,
    } = args;
    if use_tui {
        let Some(loaded) = load_tui_config(config_path.clone()) else {
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        };
        let options = TuiStartupOptions {
            target: Some(url),
            config: Some(loaded.config.clone()),
            config_source: Some(loaded.source.label()),
            budget: loaded.config.execution_budget(),
            policy: if allow_private {
                TargetPolicy::AllowPrivate
            } else {
                loaded.config.target_policy()
            },
            mode: DiagnosticRunMode::DeterministicCheck,
            enable_browser: browser,
            enable_axe: axe,
            enable_lighthouse: lighthouse,
            history_path: history,
            ..TuiStartupOptions::default()
        };
        return run_tui_cmd(options).await;
    }
    run_check(
        &url,
        config_path.as_deref(),
        profile_path.as_deref(),
        format,
        output.as_deref(),
        allow_private,
        timeout_secs,
        audit_timeout_secs,
        max_redirects,
        fail_on,
        history.as_deref(),
        AdapterOptions::from_flags(lighthouse, browser, axe).with_auto(auto_instruments),
        ai,
    )
    .await
}
