//! `nzw patrol`: autonomous patrol runs.

use netzzwergenwacht::domain::AuditTarget;
use netzzwergenwacht::events::DiagnosticRunMode;
use netzzwergenwacht::tui::TuiStartupOptions;
use std::process::ExitCode;

use super::args::{
    AudienceArg, EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_FINDINGS, EXIT_OK, OutputFormat, PatrolArgs,
    target_policy,
};
use super::check::load_optional_config;
use super::output::{render_patrol, render_portfolio_patrol};
use super::tui::run_tui_cmd;

pub(crate) async fn run_patrol_cmd(args: &PatrolArgs) -> ExitCode {
    let url = args.url.as_deref();
    let config_path = args.config.as_deref();
    let targets_path = args.targets.as_deref();
    let memory_dir = args.memory_dir.as_path();
    let (enable_level2, max_pages, allow_private, ai_enabled) =
        (args.browser, args.max_pages, args.allow_private, args.ai);
    let (format, audience) = (args.format, args.audience);
    let app_cfg = match load_optional_config(config_path) {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };
    let router = std::sync::Arc::new(
        netzzwergenwacht::intelligence::CachedProviderRouter::from_routing(&app_cfg.models),
    );
    let exec_budget = app_cfg.execution_budget();
    let backend: std::sync::Arc<dyn netzzwergenwacht::investigation::DiagnosticBackend> =
        std::sync::Arc::new(netzzwergenwacht::investigation::LiveDiagnosticBackend);
    let patrol_budget = netzzwergenwacht::patrol::PatrolBudget {
        max_pages: max_pages.max(1),
        enable_level2,
        allow_ai_escalation: ai_enabled,
        ..netzzwergenwacht::patrol::PatrolBudget::default()
    };

    if let Some(cfg_path) = targets_path {
        let cfg =
            match netzzwergenwacht::patrol::portfolio::PortfolioConfig::from_toml_file(cfg_path) {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
                }
            };
        let router_arc: Option<std::sync::Arc<dyn netzzwergenwacht::intelligence::ProviderRouter>> =
            if ai_enabled {
                Some(std::sync::Arc::<
                    netzzwergenwacht::intelligence::CachedProviderRouter,
                >::clone(&router))
            } else {
                None
            };
        let portfolio = netzzwergenwacht::patrol::portfolio::run_portfolio_patrol(
            &cfg,
            allow_private || app_cfg.policy.allow_private,
            exec_budget,
            patrol_budget,
            Some(memory_dir),
            router_arc,
            backend,
        )
        .await;
        for warning in &portfolio.warnings {
            eprintln!("warning: {warning}");
        }
        return render_portfolio_patrol(&portfolio, format);
    }

    let Some(raw_url) = url else {
        eprintln!("either <URL> or --targets <FILE> must be provided");
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    };
    let policy = target_policy(allow_private || app_cfg.policy.allow_private);
    let target = match AuditTarget::parse(raw_url, policy) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("invalid target: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    // One absolute deadline covers the patrol and its evidence persistence; the patrol gets
    // the budget minus a small reserve so persistence still fits inside it.
    let run_deadline =
        netzzwergenwacht::orchestration::RunDeadline::start(exec_budget.audit_timeout);
    let deadline = run_deadline.absolute();
    let exec_budget = netzzwergenwacht::domain::ExecutionBudget {
        audit_timeout: run_deadline.work_budget(),
        ..exec_budget
    };
    let mut report = Box::pin(netzzwergenwacht::patrol::run_patrol_with_router(
        target,
        policy,
        exec_budget,
        patrol_budget,
        Some(memory_dir),
        if ai_enabled {
            Some(router.as_ref())
        } else {
            None
        },
        backend,
    ))
    .await;
    let store_path = netzzwergenwacht::orchestration::default_evidence_db_path(None);
    if let Err(err) =
        netzzwergenwacht::orchestration::persist_patrol_run(&store_path, &report, deadline).await
    {
        eprintln!("warning: patrol evidence was not retained: {err}");
        report.store_error = Some(err.to_string());
    }

    render_and_exit_code(&report, format, audience)
}

fn render_and_exit_code(
    report: &netzzwergenwacht::patrol::PatrolReport,
    format: OutputFormat,
    audience: AudienceArg,
) -> ExitCode {
    match render_patrol(report, format, audience) {
        Ok(rendered) => {
            let _ = super::output::stdout_writeln(&rendered);
        }
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    }

    // A patrol whose evidence was lost cannot vouch for anything, quiet or not.
    if !report.execution_succeeded || report.store_error.is_some() {
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    } else if report.is_quiet_patrol {
        ExitCode::from(EXIT_OK)
    } else {
        ExitCode::from(EXIT_FINDINGS)
    }
}

pub(crate) async fn patrol_command(args: PatrolArgs) -> ExitCode {
    if !args.tui {
        return Box::pin(run_patrol_cmd(&args)).await;
    }
    let options = TuiStartupOptions {
        target: args.url,
        mode: DiagnosticRunMode::AutonomousPatrol,
        enable_browser: args.browser,
        policy: target_policy(args.allow_private),
        ..TuiStartupOptions::default()
    };
    run_tui_cmd(options).await
}
