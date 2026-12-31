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
use super::output::{emit_audit_output, emit_handoff_output};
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

/// Applies CLI budget overrides to the configured execution budget, clamped to policy ceilings.
pub(crate) fn budget_with_overrides(
    app_cfg: &AppConfig,
    timeout_secs: Option<u64>,
    audit_timeout_secs: Option<u64>,
    max_redirects: Option<usize>,
) -> netzzwergenwacht::domain::ExecutionBudget {
    use netzzwergenwacht::domain::ExecutionBudget;
    let mut budget = app_cfg.execution_budget();
    if let Some(secs) = timeout_secs {
        budget.http_timeout =
            Duration::from_secs(secs.clamp(1, ExecutionBudget::MAX_HTTP_TIMEOUT_SECS));
    }
    if let Some(secs) = audit_timeout_secs {
        budget.audit_timeout =
            Duration::from_secs(secs.clamp(1, ExecutionBudget::MAX_AUDIT_TIMEOUT_SECS));
    }
    if let Some(hops) = max_redirects {
        budget.max_redirects = hops.min(ExecutionBudget::MAX_REDIRECTS);
    }
    budget
}

pub(crate) async fn run_check(args: &CheckArgs) -> ExitCode {
    let url = args.url.as_str();
    let config_path = args.config.as_deref();
    let profile_path = args.profile.as_deref();
    let output = args.output.as_deref();
    let history = args.history.as_deref();
    let adapters = AdapterOptions::from_flags(args.lighthouse, args.browser, args.axe)
        .with_auto(args.auto_instruments);
    let (format, allow_private, timeout_secs) =
        (args.format, args.allow_private, args.timeout_secs);
    let (audit_timeout_secs, max_redirects) = (args.audit_timeout_secs, args.max_redirects);
    let (fail_on, ai) = (args.fail_on, args.ai);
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

    let mut budget =
        budget_with_overrides(&app_cfg, timeout_secs, audit_timeout_secs, max_redirects);
    // One absolute deadline covers collection and evidence persistence; collection gets the
    // budget minus a small reserve so persistence still fits inside it.
    let run_deadline = netzzwergenwacht::orchestration::RunDeadline::start(budget.audit_timeout);
    let audit_deadline = run_deadline.absolute();
    budget.audit_timeout = run_deadline.work_budget();

    let mut report = netzzwergenwacht::orchestration::execute_check(
        &netzzwergenwacht::orchestration::CheckExecutionRequest {
            target: target.clone(),
            budget,
            policy: target_pol,
            caa_doh_endpoint: app_cfg.dns.caa_doh_endpoint.clone(),
            requested_instruments: adapters.requested,
            auto_instruments: adapters.auto_instruments,
            check_external: policy_cfg.external_link_checks,
            user_agent_comparison: args.user_agent_comparison,
        },
    )
    .await;

    let (eval, assessment) = persist_default_check_store(
        &mut report,
        &policy_cfg,
        quality_profile.as_ref(),
        audit_deadline,
        args.evidence_dir.as_deref(),
        args.no_store,
    )
    .await;

    if let Some(history_path) = history
        && let Err(code) = persist_check_history(
            history_path,
            &report,
            netzzwergenwacht::evidence_store::RunVerdicts {
                assessment: &assessment,
                acceptance: Some(&eval),
            },
        )
        .await
    {
        return code;
    }

    let code = exit_code_for_report(&report, &eval);

    if ai {
        report.ai_synthesis = run_optional_ai(&report).await;
    }

    if format == OutputFormat::Handoff {
        return emit_handoff_output(&report, args.source_repo.as_deref(), output, code);
    }
    if args.source_repo.is_some() {
        eprintln!("warning: --source-repo is only applied with --format handoff; ignoring");
    }

    emit_audit_output(
        &report,
        &eval,
        &assessment,
        format,
        output,
        code,
        policy_cfg.fail_on_severity,
    )
}

async fn persist_default_check_store(
    report: &mut analysis::AuditReport,
    policy_cfg: &PolicyConfig,
    quality_profile: Option<&netzzwergenwacht::analysis::profile::ApplicationQualityProfile>,
    audit_deadline: tokio::time::Instant,
    evidence_dir: Option<&Path>,
    no_store: bool,
) -> (
    config::PolicyEvaluation,
    analysis::assessment::QualityAssessment,
) {
    // The verdicts shown to the operator are the ones stored with the run, so they are computed
    // before the evidence is written.
    let mut eval = config::evaluate_policy(report, policy_cfg);
    let mut assessment =
        netzzwergenwacht::analysis::profile::assess_with_profile(report, quality_profile);
    if no_store {
        return (eval, assessment);
    }
    let default_store = netzzwergenwacht::orchestration::default_evidence_db_path(evidence_dir);
    let check_run_id = netzzwergenwacht::orchestration::unique_run_id("check");
    let persistence_deadline =
        audit_deadline.max(tokio::time::Instant::now() + Duration::from_millis(500));
    if let Err(err) = netzzwergenwacht::orchestration::persist_audit_run(
        &default_store,
        &check_run_id,
        report,
        Some(netzzwergenwacht::evidence_store::RunVerdicts {
            assessment: &assessment,
            acceptance: Some(&eval),
        }),
        persistence_deadline,
    )
    .await
    {
        // Recorded on the report so JSON consumers see it and the policy gate fails on it. The
        // run was not stored, so the verdicts are recomputed with the failure included.
        report.store_error = Some(err.to_string());
        eval = config::evaluate_policy(report, policy_cfg);
        assessment =
            netzzwergenwacht::analysis::profile::assess_with_profile(report, quality_profile);
    }
    (eval, assessment)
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
    verdicts: netzzwergenwacht::evidence_store::RunVerdicts<'_>,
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
        let run_id = netzzwergenwacht::orchestration::unique_run_id("check");
        let _ = store
            .record_audit_report(
                &run_id,
                report.target.as_str(),
                report,
                report.captured_at_unix_secs,
                Some(verdicts),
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
    let discovery = config::ConfigDiscovery {
        explicit: path.map(Path::to_path_buf),
        ..config::ConfigDiscovery::from_process()
    };
    discovery
        .resolve()
        .map(|loaded| loaded.config)
        .map_err(|err| {
            eprintln!("invalid configuration: {err}");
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
    if !args.tui {
        return run_check(&args).await;
    }
    let Some(loaded) = load_tui_config(args.config.clone()) else {
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    };
    let options = TuiStartupOptions {
        target: Some(args.url),
        config: Some(loaded.config.clone()),
        config_source: Some(loaded.source.label()),
        budget: loaded.config.execution_budget(),
        policy: if args.allow_private {
            TargetPolicy::AllowPrivate
        } else {
            loaded.config.target_policy()
        },
        mode: DiagnosticRunMode::DeterministicCheck,
        enable_browser: args.browser,
        enable_axe: args.axe,
        enable_lighthouse: args.lighthouse,
        history_path: args.history,
        ..TuiStartupOptions::default()
    };
    run_tui_cmd(options).await
}

#[cfg(test)]
mod tests {
    use super::budget_with_overrides;
    use netzzwergenwacht::config::AppConfig;
    use netzzwergenwacht::domain::ExecutionBudget;

    #[test]
    fn budget_with_overrides_clamps_to_policy_ceilings() {
        let budget =
            budget_with_overrides(&AppConfig::default(), Some(u64::MAX), Some(0), Some(999));
        assert_eq!(
            budget.http_timeout.as_secs(),
            ExecutionBudget::MAX_HTTP_TIMEOUT_SECS
        );
        assert_eq!(budget.audit_timeout.as_secs(), 1);
        assert_eq!(budget.max_redirects, ExecutionBudget::MAX_REDIRECTS);
    }
}
