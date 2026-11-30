//! `nzw patrol`: autonomous patrol runs.

use netzzwergenwacht::brigade::MOTTO;
use netzzwergenwacht::domain::AuditTarget;
use netzzwergenwacht::events::DiagnosticRunMode;
use netzzwergenwacht::tui::TuiStartupOptions;
use std::path::Path;
use std::process::ExitCode;

use super::args::{
    AudienceArg, EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_FINDINGS, EXIT_OK, OutputFormat, PatrolArgs,
    target_policy,
};
use super::check::load_optional_config;
use super::output::render_portfolio_patrol;
use super::tui::run_tui_cmd;

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn run_patrol_cmd(
    url: Option<&str>,
    config_path: Option<&Path>,
    targets_path: Option<&Path>,
    enable_level2: bool,
    memory_dir: &Path,
    max_pages: usize,
    allow_private: bool,
    format: OutputFormat,
    audience: AudienceArg,
) -> ExitCode {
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
        let router_arc: std::sync::Arc<dyn netzzwergenwacht::intelligence::ProviderRouter> = router;
        let portfolio = netzzwergenwacht::patrol::portfolio::run_portfolio_patrol(
            &cfg,
            allow_private || app_cfg.policy.allow_private,
            exec_budget,
            patrol_budget,
            Some(memory_dir),
            Some(router_arc),
            backend,
        )
        .await;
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
    let report = Box::pin(netzzwergenwacht::patrol::run_patrol_with_router(
        target,
        policy,
        exec_budget,
        patrol_budget,
        Some(memory_dir),
        Some(router.as_ref()),
        backend,
    ))
    .await;
    let store_path = netzzwergenwacht::orchestration::default_evidence_db_path(None);
    let _ = netzzwergenwacht::orchestration::persist_patrol_run(&store_path, &report).await;

    match format {
        OutputFormat::Json => match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("failed to serialise patrol report: {err}");
                return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
            }
        },
        OutputFormat::Markdown | OutputFormat::Llm => {
            let role = audience.into();
            println!(
                "{}",
                netzzwergenwacht::patrol::render_patrol_markdown(&report, role)
            );
        }
        OutputFormat::Text => {
            println!(
                "NETZZWERGENWACHT — Autonomous Patrol #{} ({MOTTO})",
                report.patrol_number
            );
            println!("Target: {}", report.target.as_str());
            println!("Summary: {}", report.executive_summary);
            println!("Coverage: {}", report.coverage_summary);
            if !report.anomalies.is_empty() {
                println!("\nAnomalies ({}):", report.anomalies.len());
                for a in &report.anomalies {
                    println!("  - [{}] ({:?}) {}", a.id, a.severity, a.summary);
                }
            }
        }
        OutputFormat::Html => {
            let md = netzzwergenwacht::patrol::render_patrol_markdown(&report, audience.into());
            println!(
                "{}",
                netzzwergenwacht::report_html::wrap_preformatted_html(
                    &format!("Autonomous Patrol #{}", report.patrol_number),
                    &md,
                )
            );
        }
        OutputFormat::Sarif
        | OutputFormat::Junit
        | OutputFormat::Github
        | OutputFormat::Sitemap
        | OutputFormat::Llms => {
            println!("{}", netzzwergenwacht::report_sarif::empty_sarif());
        }
    }

    if !report.execution_succeeded {
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    } else if report.is_quiet_patrol {
        ExitCode::from(EXIT_OK)
    } else {
        ExitCode::from(EXIT_FINDINGS)
    }
}

pub(crate) async fn patrol_command(args: PatrolArgs) -> ExitCode {
    let PatrolArgs {
        url,
        config: config_path,
        targets,
        browser,
        memory_dir,
        max_pages,
        allow_private,
        format,
        audience,
        tui: use_tui,
    } = args;
    if use_tui {
        let options = TuiStartupOptions {
            target: url,
            mode: DiagnosticRunMode::AutonomousPatrol,
            enable_browser: browser,
            policy: target_policy(allow_private),
            ..TuiStartupOptions::default()
        };
        return run_tui_cmd(options).await;
    }
    Box::pin(run_patrol_cmd(
        url.as_deref(),
        config_path.as_deref(),
        targets.as_deref(),
        browser,
        &memory_dir,
        max_pages,
        allow_private,
        format,
        audience,
    ))
    .await
}
