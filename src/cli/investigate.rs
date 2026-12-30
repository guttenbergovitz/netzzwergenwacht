//! `nzw investigate` and `nzw verify`: agentic investigation and re-verification.

use netzzwergenwacht::analysis::{self};
use netzzwergenwacht::brigade::MOTTO;
use netzzwergenwacht::collection;
use netzzwergenwacht::domain::{AuditTarget, CollectorOutcome, TargetPolicy};
use netzzwergenwacht::events::DiagnosticRunMode;
use netzzwergenwacht::persistence::{self};
use netzzwergenwacht::tui::TuiStartupOptions;
use std::path::Path;
use std::process::ExitCode;

use super::args::{
    AudienceArg, EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_FINDINGS, EXIT_OK, EmbedderApiArg,
    InvestigateArgs, OutputFormat, VerifyArgs, target_policy,
};
use super::output::{print_investigation_text, write_output_or_stdout};
use super::tui::{load_tui_config, run_tui_cmd};

pub(crate) async fn run_verify(
    baseline_path: &Path,
    url: &str,
    allow_private: bool,
    format: OutputFormat,
    output: Option<&Path>,
) -> ExitCode {
    let policy = target_policy(allow_private);
    let target = match AuditTarget::parse(url, policy) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("invalid target: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    let baseline = match persistence::load_latest_or_single(baseline_path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("failed to load baseline {}: {err}", baseline_path.display());
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };

    let budget = netzzwergenwacht::domain::ExecutionBudget::default();
    let snap = collection::collect_http(&target, &budget, policy).await;
    let current = analysis::run_all(&snap);
    let diff = persistence::diff_reports(&baseline, &current);

    match format {
        OutputFormat::Json => match serde_json::to_string_pretty(&diff) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("failed to serialise verification report: {err}");
                return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
            }
        },
        OutputFormat::Text => {
            println!("NETZZWERGENWACHT — Remediation Verification ({MOTTO})");
            println!(
                "Target: {} | Resolved: {} | Persisting: {} | Unverified: {} | New: {}",
                diff.current_target,
                diff.summary.resolved_count,
                diff.summary.persisting_count,
                diff.summary.unverified_count,
                diff.summary.new_count
            );
        }
        OutputFormat::Markdown | OutputFormat::Llm => {
            println!("# NetzZwergenWacht Verification Report\n");
            println!("- **Target**: {}", diff.current_target);
            println!("- **Resolved**: {}", diff.summary.resolved_count);
            println!("- **Persisting**: {}", diff.summary.persisting_count);
            println!("- **Unverified**: {}", diff.summary.unverified_count);
            println!("- **New**: {}", diff.summary.new_count);
        }
        OutputFormat::Html => {
            let html = netzzwergenwacht::report_html::render_diff_html(&diff);
            if let Err(code) = write_output_or_stdout(output, &html) {
                return code;
            }
        }
        OutputFormat::Sarif
        | OutputFormat::Junit
        | OutputFormat::Github
        | OutputFormat::Sitemap
        | OutputFormat::Llms => {
            let sarif = netzzwergenwacht::report_sarif::render_diff_sarif(&diff);
            if let Err(code) = write_output_or_stdout(output, &sarif) {
                return code;
            }
        }
    }

    if matches!(current.http, CollectorOutcome::Failed { .. }) {
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    } else if diff.summary.persisting_count > 0
        || diff.summary.new_count > 0
        || diff.summary.unverified_count > 0
    {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::from(EXIT_OK)
    }
}

fn resolve_embedder_config(
    config_path: Option<&Path>,
    embedder_url: Option<String>,
    embedder_model: Option<String>,
    embedder_api: Option<EmbedderApiArg>,
) -> Result<Option<netzzwergenwacht::config::EmbedderConfig>, String> {
    let mut cfg = if let Some(path) = config_path {
        netzzwergenwacht::config::AppConfig::from_toml_file(path)
            .map_err(|err| format!("failed to load config {}: {err}", path.display()))?
    } else {
        netzzwergenwacht::config::AppConfig::default()
    };
    if let Some(url) = embedder_url {
        cfg.embedder.base_url = Some(url);
    }
    if let Some(model) = embedder_model {
        cfg.embedder.model = Some(model);
    }
    if let Some(api) = embedder_api {
        cfg.embedder.api = api.into();
    }
    cfg.validate().map_err(|err| err.to_string())?;
    Ok(cfg.embedder.base_url.is_some().then_some(cfg.embedder))
}

async fn run_baseline_without_model(
    target: AuditTarget,
    policy: netzzwergenwacht::domain::TargetPolicy,
    format: OutputFormat,
    reason: &str,
) -> ExitCode {
    let mut budget = netzzwergenwacht::domain::ExecutionBudget::default();
    let run_deadline = netzzwergenwacht::orchestration::RunDeadline::start(budget.audit_timeout);
    let deadline = run_deadline.absolute();
    budget.audit_timeout = run_deadline.work_budget();
    let mut report = netzzwergenwacht::orchestration::execute_check(
        &netzzwergenwacht::orchestration::CheckExecutionRequest {
            target,
            budget,
            policy,
            caa_doh_endpoint: None,
            requested_instruments: std::collections::BTreeSet::new(),
            auto_instruments: false,
            check_external: false,
            user_agent_comparison: false,
        },
    )
    .await;
    let store_path = netzzwergenwacht::orchestration::default_evidence_db_path(None);
    let run_id = netzzwergenwacht::orchestration::unique_run_id("investigate-baseline");
    if let Err(err) = netzzwergenwacht::orchestration::persist_audit_run(
        &store_path,
        &run_id,
        &report,
        None,
        deadline,
    )
    .await
    {
        eprintln!("warning: baseline evidence was not retained: {err}");
        report.store_error = Some(err.to_string());
    }
    let eval = netzzwergenwacht::config::evaluate_policy(
        &report,
        &netzzwergenwacht::config::PolicyConfig::default(),
    );
    let assessment = netzzwergenwacht::analysis::assessment::assess_audit_report(&report);
    eprintln!(
        "agentic investigation not completed: KommandantZwerg unavailable ({reason}); deterministic baseline retained below"
    );
    super::output::emit_audit_output(
        &report,
        &eval,
        &assessment,
        format,
        None,
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR),
        None,
    )
}

const fn is_supported_investigate_format(format: OutputFormat) -> bool {
    matches!(
        format,
        OutputFormat::Json
            | OutputFormat::Text
            | OutputFormat::Markdown
            | OutputFormat::Llm
            | OutputFormat::Html
    )
}

pub(crate) async fn run_investigate(
    url: &str,
    objective: String,
    allow_private: bool,
    format: OutputFormat,
    audience: AudienceArg,
    show_events: bool,
    embedder: Option<&netzzwergenwacht::config::EmbedderConfig>,
) -> ExitCode {
    if !is_supported_investigate_format(format) {
        eprintln!(
            "format `{format:?}` is not supported for `nzw investigate` (use text, json, markdown, llm or html)"
        );
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    }
    let policy = target_policy(allow_private);
    let target = match AuditTarget::parse(url, policy) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("invalid target: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    let llm = match netzzwergenwacht::intelligence::OpenAiCompatibleProvider::from_env() {
        Ok(p) => p,
        Err(err) => {
            return run_baseline_without_model(target, policy, format, &err.to_string()).await;
        }
    };

    let backend = std::sync::Arc::new(netzzwergenwacht::investigation::LiveDiagnosticBackend);
    let mut budget = netzzwergenwacht::investigation::InvestigationBudget::default();
    // One absolute deadline covers the investigation and its evidence persistence; the
    // investigation gets the budget minus a small reserve so persistence still fits.
    let run_deadline = netzzwergenwacht::orchestration::RunDeadline::start(budget.max_duration);
    let deadline = run_deadline.absolute();
    budget.max_duration = run_deadline.work_budget();
    let mut report = netzzwergenwacht::investigation::run_investigation_with_embedder(
        target, objective, policy, budget, backend, &llm, embedder,
    )
    .await;
    let store_path = netzzwergenwacht::orchestration::default_evidence_db_path(None);
    if let Err(err) =
        netzzwergenwacht::orchestration::persist_investigation_run(&store_path, &report, deadline)
            .await
    {
        eprintln!("warning: investigation evidence was not retained: {err}");
        report.store_error = Some(err.to_string());
    }

    match format {
        OutputFormat::Json => match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("failed to serialise investigation report: {err}");
                return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
            }
        },
        OutputFormat::Text | OutputFormat::Markdown | OutputFormat::Llm => {
            if matches!(format, OutputFormat::Markdown | OutputFormat::Llm) {
                println!(
                    "{}",
                    netzzwergenwacht::investigation::render_role_perspective_markdown(
                        &report,
                        audience.into()
                    )
                );
            } else {
                print_investigation_text(&report, show_events);
            }
        }
        OutputFormat::Html => {
            let md = netzzwergenwacht::investigation::render_role_perspective_markdown(
                &report,
                audience.into(),
            );
            println!(
                "{}",
                netzzwergenwacht::report_html::wrap_preformatted_html("Investigation Report", &md)
            );
        }
        OutputFormat::Sarif
        | OutputFormat::Junit
        | OutputFormat::Github
        | OutputFormat::Sitemap
        | OutputFormat::Llms => {
            eprintln!(
                "format `{format:?}` is not supported for `nzw investigate` (use text, json, markdown, llm or html)"
            );
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    }
    // An investigation whose evidence was lost cannot vouch for its conclusion.
    if report.store_error.is_some() {
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    }
    match report.state {
        netzzwergenwacht::investigation::InvestigationState::Failed
        | netzzwergenwacht::investigation::InvestigationState::Cancelled => {
            ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
        }
        netzzwergenwacht::investigation::InvestigationState::PartiallyCompleted
        | netzzwergenwacht::investigation::InvestigationState::BudgetExhausted => {
            ExitCode::from(EXIT_FINDINGS)
        }
        _ => match report.release_readiness.state {
            netzzwergenwacht::investigation::ReleaseReadinessState::NoBlockingFindingsWithinScope => {
                ExitCode::from(EXIT_OK)
            }
            _ => ExitCode::from(EXIT_FINDINGS),
        },
    }
}

pub(crate) async fn investigate_command(args: InvestigateArgs) -> ExitCode {
    let InvestigateArgs {
        url,
        objective,
        allow_private,
        format,
        audience,
        events,
        tui: use_tui,
        config,
        embedder_url,
        embedder_model,
        embedder_api,
    } = args;
    if use_tui {
        let Some(loaded) = load_tui_config(config) else {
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
            mode: DiagnosticRunMode::AgenticInvestigation,
            objective,
            ..TuiStartupOptions::default()
        };
        return run_tui_cmd(options).await;
    }
    let embedder = match resolve_embedder_config(
        config.as_deref(),
        embedder_url,
        embedder_model,
        embedder_api,
    ) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("invalid configuration: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    Box::pin(run_investigate(
        &url,
        objective,
        allow_private,
        format,
        audience,
        events,
        embedder.as_ref(),
    ))
    .await
}

pub(crate) async fn verify_command(args: VerifyArgs) -> ExitCode {
    let VerifyArgs {
        baseline,
        url,
        allow_private,
        format,
        output,
    } = args;
    run_verify(&baseline, &url, allow_private, format, output.as_deref()).await
}
