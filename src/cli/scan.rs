//! `nzw scan`: bounded crawl with retained evidence.

use netzzwergenwacht::config::{self};
use netzzwergenwacht::domain::AuditTarget;
use netzzwergenwacht::scan_report::{ScanReport, scan_run_id, unix_now_secs};
use std::path::PathBuf;
use std::process::ExitCode;

use super::args::{EXIT_COLLECTION_OR_INPUT_ERROR, ScanArgs, ScanLevelArg, target_policy};
use super::check::{budget_with_overrides, merge_policy};
use super::exit::exit_code_for_acceptance;
use super::output::{render_scan, write_output_or_stdout};

pub(crate) async fn scan_command(args: ScanArgs) -> ExitCode {
    let use_cache = !args.no_cache;
    let use_auto_instruments = !args.no_auto_instruments;
    let crawl_strategy = effective_strategy(&args);
    let selection = match load_rule_selection(
        args.ignore_file.as_deref(),
        args.rule_include,
        args.rule_exclude,
    ) {
        Ok(selection) => selection,
        Err(code) => return code,
    };

    let (effective_max_pages, effective_max_depth) =
        effective_bounds(args.level, args.max_pages, args.max_depth);
    let (loaded, policy, target) =
        match resolve_config_and_target(args.config, &args.url, args.allow_private) {
            Ok(resolved) => resolved,
            Err(code) => return code,
        };
    let exec_budget = budget_with_overrides(&loaded.config, None, args.audit_timeout_secs, None);
    let crawl_budget = netzzwergenwacht::discovery::CrawlBudget {
        max_pages: effective_max_pages,
        max_depth: effective_max_depth,
        max_duration: exec_budget.audit_timeout,
    };
    let directory = args
        .evidence_dir
        .unwrap_or_else(|| PathBuf::from(".nzw/evidence"));
    let exec_result = netzzwergenwacht::orchestration::execute_scan(
        &netzzwergenwacht::orchestration::ScanExecutionRequest {
            target: target.clone(),
            crawl_budget,
            exec_budget,
            policy,
            strategy: crawl_strategy,
            rule_selection: selection,
            use_cache,
            auto_instruments: use_auto_instruments,
            browser_sample: args.browser_sample,
            check_external: args.check_external,
            evidence_dir: directory.clone(),
        },
    )
    .await;
    let audit_deadline = exec_result.audit_deadline;
    let mut summary = exec_result.summary;
    let external_link_checks = exec_result.external_link_checks;
    let quality_assessment = exec_result.quality_assessment;

    let run_id = scan_run_id(&target);
    let policy_cfg = merge_policy(&loaded.config.policy, args.allow_private, args.fail_on);
    // The verdicts shown to the operator are the ones stored with the run. A persistence failure
    // means nothing was stored, and the acceptance reported below then includes it.
    let stored_acceptance =
        config::evaluate_crawl_policy(&summary, &policy_cfg, exec_result.deadline_exceeded, None);
    let (stored_at, store_error, persistence_ms) = retain_evidence(
        &directory,
        &run_id,
        &target,
        &summary,
        &quality_assessment,
        &stored_acceptance,
        audit_deadline,
    )
    .await;
    let timings = netzzwergenwacht::scan_report::ScanTimings {
        execution_ms: exec_result.duration_ms,
        persistence_ms,
    };

    let acceptance = config::evaluate_crawl_policy(
        &summary,
        &policy_cfg,
        exec_result.deadline_exceeded,
        store_error.as_deref(),
    );

    let report = build_scan_report(
        run_id,
        &target,
        &mut summary,
        args.format,
        ReportOutcome {
            quality_assessment,
            acceptance,
            external_link_checks,
            stored_at,
            store_error,
            timings,
        },
    );
    let rendered = match render_scan(&report, &summary, args.format, policy_cfg.fail_on_severity) {
        Ok(rendered) => rendered,
        Err(err) => {
            eprintln!("scan error: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    if let Err(code) = write_output_or_stdout(args.output.as_deref(), &rendered) {
        return code;
    }
    exit_code_for_acceptance(report.acceptance.outcome)
}

struct ReportOutcome {
    quality_assessment: netzzwergenwacht::analysis::assessment::QualityAssessment,
    acceptance: config::PolicyEvaluation,
    external_link_checks: Vec<netzzwergenwacht::collection::ExternalLinkCheck>,
    stored_at: Option<String>,
    store_error: Option<String>,
    timings: netzzwergenwacht::scan_report::ScanTimings,
}

/// Moves heavy scan vectors into [`ScanReport`] when the output format does not read them from
/// `summary`, avoiding a second full-crawl copy in memory (`netzzwergenwacht-1mo`).
fn build_scan_report(
    run_id: String,
    target: &AuditTarget,
    summary: &mut netzzwergenwacht::discovery::CrawlSummary,
    format: super::args::OutputFormat,
    outcome: ReportOutcome,
) -> ScanReport {
    let needs_summary_vecs = matches!(
        format,
        super::args::OutputFormat::Llm
            | super::args::OutputFormat::Junit
            | super::args::OutputFormat::Github
            | super::args::OutputFormat::Sitemap
            | super::args::OutputFormat::Llms
            | super::args::OutputFormat::Handoff
    );
    let (page_diagnostics, resources, systemic_issues, graph_results) = if needs_summary_vecs {
        (
            summary.page_diagnostics.clone(),
            summary.resources.clone(),
            summary.systemic_issues.clone(),
            summary.graph_results.clone(),
        )
    } else {
        (
            std::mem::take(&mut summary.page_diagnostics),
            std::mem::take(&mut summary.resources),
            std::mem::take(&mut summary.systemic_issues),
            std::mem::take(&mut summary.graph_results),
        )
    };
    ScanReport {
        run_id,
        application: target.as_str().to_owned(),
        seed_url: summary.seed.as_str().to_owned(),
        coverage: summary.coverage,
        page_diagnostics,
        resources,
        systemic_issues,
        graph_results,
        quality_assessment: outcome.quality_assessment,
        acceptance: outcome.acceptance,
        external_link_checks: outcome.external_link_checks,
        browser_sampling: summary.browser_sampling.take(),
        stored_at: outcome.stored_at,
        store_error: outcome.store_error,
        timings: outcome.timings,
    }
}

/// Loads the configuration and validates the target under the resulting policy.
fn resolve_config_and_target(
    explicit: Option<PathBuf>,
    url: &str,
    allow_private: bool,
) -> Result<
    (
        config::LoadedConfig,
        netzzwergenwacht::domain::TargetPolicy,
        AuditTarget,
    ),
    ExitCode,
> {
    let discovery = config::ConfigDiscovery {
        explicit,
        ..config::ConfigDiscovery::from_process()
    };
    let loaded = discovery.resolve().map_err(|err| {
        eprintln!("{err}");
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    })?;
    let policy = target_policy(allow_private || loaded.config.policy.allow_private);
    let target = AuditTarget::parse(url, policy).map_err(|err| {
        eprintln!("invalid target: {err}");
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    })?;
    Ok((loaded, policy, target))
}

/// Builds the rule selection from the ignore file (or a local `.nzwignore`) plus CLI overrides.
fn load_rule_selection(
    ignore_file: Option<&std::path::Path>,
    include: Vec<String>,
    exclude: Vec<String>,
) -> Result<netzzwergenwacht::analysis::RuleSelection, ExitCode> {
    let mut selection = if let Some(path) = ignore_file {
        match netzzwergenwacht::analysis::RuleSelection::from_ignore_file(path) {
            Ok(selection) => selection,
            Err(err) => {
                eprintln!("scan error: {err}");
                return Err(ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR));
            }
        }
    } else {
        let default_ignore = PathBuf::from(".nzwignore");
        if default_ignore.exists() {
            netzzwergenwacht::analysis::RuleSelection::from_ignore_file(&default_ignore)
                .unwrap_or_default()
        } else {
            netzzwergenwacht::analysis::RuleSelection::default()
        }
    };
    selection.include.extend(include);
    selection.exclude.extend(exclude);
    Ok(selection)
}

/// Persists the crawl run and returns where it was stored, or why it could not be, and how many
/// milliseconds that took.
///
/// A storage failure never aborts the scan: the report still reaches the operator and says
/// plainly that its evidence was not retained.
async fn retain_evidence(
    directory: &std::path::Path,
    run_id: &str,
    target: &AuditTarget,
    summary: &netzzwergenwacht::discovery::CrawlSummary,
    assessment: &netzzwergenwacht::analysis::assessment::QualityAssessment,
    acceptance: &config::PolicyEvaluation,
    audit_deadline: tokio::time::Instant,
) -> (Option<String>, Option<String>, u64) {
    let started = std::time::Instant::now();
    let verdicts = netzzwergenwacht::evidence_store::RunVerdicts {
        assessment,
        acceptance: Some(acceptance),
    };
    let store_path = netzzwergenwacht::orchestration::default_evidence_db_path(Some(directory));
    let persistence_deadline =
        audit_deadline.max(tokio::time::Instant::now() + std::time::Duration::from_millis(500));
    let (stored_at, store_error) = match netzzwergenwacht::orchestration::persist_crawl_run(
        &store_path,
        run_id,
        target.as_str(),
        summary,
        unix_now_secs(),
        Some(verdicts),
        Some(persistence_deadline),
    )
    .await
    {
        Ok(()) => (Some(store_path.display().to_string()), None),
        Err(err) => (None, Some(err.to_string())),
    };
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    (stored_at, store_error, elapsed_ms)
}

/// An explicit `--strategy` always applies. Without one, the crawl is adaptive, or HTTP-only
/// when automatic instruments are disabled. Previously `--no-auto-instruments` silently
/// overrode an explicit `--strategy rendered`.
fn effective_strategy(args: &ScanArgs) -> netzzwergenwacht::discovery::CrawlStrategy {
    match args.strategy {
        Some(strategy) => strategy.into_crawl_strategy(),
        None if args.no_auto_instruments => netzzwergenwacht::discovery::CrawlStrategy::Http,
        None => netzzwergenwacht::discovery::CrawlStrategy::Adaptive,
    }
}

/// Explicit page and depth limits override the audit level's defaults; at least one page is crawled.
fn effective_bounds(
    level: ScanLevelArg,
    max_pages: Option<usize>,
    max_depth: Option<usize>,
) -> (usize, usize) {
    let (level_pages, level_depth) = level.into_audit_level().default_crawl_bounds();
    (
        max_pages.unwrap_or(level_pages).max(1),
        max_depth.unwrap_or(level_depth),
    )
}

#[cfg(test)]
mod tests {
    use super::effective_strategy;
    use crate::cli::args::{Cli, Command};
    use clap::Parser;
    use netzzwergenwacht::discovery::CrawlStrategy;

    fn strategy(args: &[&str]) -> CrawlStrategy {
        let cli = Cli::try_parse_from([&["nzw", "scan", "https://example.org/"], args].concat())
            .expect("valid scan arguments");
        let Command::Scan(scan) = cli.command else {
            panic!("expected the scan command");
        };
        effective_strategy(&scan)
    }

    #[test]
    fn explicit_strategy_wins_over_disabled_instruments() {
        assert_eq!(
            strategy(&["--no-auto-instruments", "--strategy", "rendered"]),
            CrawlStrategy::Rendered
        );
        assert_eq!(strategy(&["--no-auto-instruments"]), CrawlStrategy::Http);
        assert_eq!(strategy(&[]), CrawlStrategy::Adaptive);
    }
}
