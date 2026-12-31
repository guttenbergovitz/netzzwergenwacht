//! `nzw investigate` and `nzw verify`: agentic investigation and re-verification.

use netzzwergenwacht::brigade::MOTTO;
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

enum VerifyBaseline {
    File(Box<netzzwergenwacht::analysis::AuditReport>),
    Stored(netzzwergenwacht::evidence_store::StoredAuditBaseline),
}

async fn load_verify_baseline(
    baseline_path: Option<&Path>,
    store_path: &Path,
    target_url: &str,
) -> Result<VerifyBaseline, ExitCode> {
    if let Some(path) = baseline_path {
        return persistence::load_latest_or_single(path)
            .map(|report| VerifyBaseline::File(Box::new(report)))
            .map_err(|err| {
                eprintln!("failed to load baseline {}: {err}", path.display());
                ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
            });
    }
    if !store_path.exists() {
        eprintln!(
            "no evidence store found at {}; run an audit first or pass --baseline <PATH>",
            store_path.display()
        );
        return Err(ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR));
    }
    let store = netzzwergenwacht::evidence_store::EvidenceStore::open(store_path)
        .await
        .map_err(|err| {
            eprintln!("failed to open evidence store: {err}");
            ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
        })?;
    match store.latest_audit_baseline(target_url).await {
        Ok(Some(baseline)) => Ok(VerifyBaseline::Stored(baseline)),
        Ok(None) => {
            eprintln!(
                "no stored baseline with evaluated_rules found for {target_url}; run a fresh audit or pass --baseline <PATH>"
            );
            Err(ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR))
        }
        Err(err) => {
            eprintln!("failed to read stored baseline: {err}");
            Err(ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR))
        }
    }
}

fn resolve_verify_instruments(
    baseline: &VerifyBaseline,
    browser: bool,
    axe: bool,
    lighthouse: bool,
) -> std::collections::BTreeSet<netzzwergenwacht::adapters::DiagnosticInstrument> {
    use netzzwergenwacht::adapters::DiagnosticInstrument;
    use netzzwergenwacht::analysis::Level2Collector;
    use netzzwergenwacht::domain::CollectorState;

    let mut set = std::collections::BTreeSet::new();
    if browser {
        set.insert(DiagnosticInstrument::Browser);
    }
    if axe {
        set.insert(DiagnosticInstrument::Axe);
    }
    if lighthouse {
        set.insert(DiagnosticInstrument::Lighthouse);
    }
    match baseline {
        VerifyBaseline::File(report) => {
            for col in &report.level2_collectors {
                if matches!(
                    col.state,
                    CollectorState::Captured | CollectorState::Partial
                ) {
                    match col.collector {
                        Level2Collector::Browser => {
                            set.insert(DiagnosticInstrument::Browser);
                        }
                        Level2Collector::Axe => {
                            set.insert(DiagnosticInstrument::Axe);
                        }
                        Level2Collector::Lighthouse => {
                            set.insert(DiagnosticInstrument::Lighthouse);
                        }
                    }
                }
            }
        }
        VerifyBaseline::Stored(stored) => {
            for rule in &stored.evaluated_rules {
                if rule.starts_with("browser.") || rule.starts_with("a11y.rendered.") {
                    set.insert(DiagnosticInstrument::Browser);
                } else if rule.starts_with("a11y.axe.") {
                    set.insert(DiagnosticInstrument::Axe);
                } else if rule.starts_with("perf.lighthouse.") {
                    set.insert(DiagnosticInstrument::Lighthouse);
                }
            }
        }
    }
    set
}

#[derive(Clone, Copy, Default)]
pub(crate) struct VerifyInstruments {
    pub(crate) browser: bool,
    pub(crate) axe: bool,
    pub(crate) lighthouse: bool,
}

#[expect(
    clippy::too_many_arguments,
    reason = "Verify command threads explicit baseline, rule filter, screenshot runs and collector overrides"
)]
pub(crate) async fn run_verify(
    baseline_path: Option<&Path>,
    url: &str,
    allow_private: bool,
    format: OutputFormat,
    output: Option<&Path>,
    rule_filter: Option<&str>,
    screenshot_run_ids: Option<(&str, &str)>,
    instruments: VerifyInstruments,
) -> ExitCode {
    let policy = target_policy(allow_private);
    let target = match AuditTarget::parse(url, policy) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("invalid target: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    let store_path = netzzwergenwacht::orchestration::default_evidence_db_path(None);
    let baseline = match load_verify_baseline(baseline_path, &store_path, target.as_str()).await {
        Ok(b) => b,
        Err(code) => return code,
    };

    let application = target.host();
    let expected_versions = match snapshot_lifecycle_versions(&store_path, application).await {
        Ok(map) => map,
        Err(err) => {
            eprintln!("warning: could not snapshot finding lifecycle versions: {err}");
            std::collections::BTreeMap::new()
        }
    };
    let budget = netzzwergenwacht::domain::ExecutionBudget::default();
    let requested_instruments = resolve_verify_instruments(
        &baseline,
        instruments.browser,
        instruments.axe,
        instruments.lighthouse,
    );
    let current = netzzwergenwacht::orchestration::execute_check(
        &netzzwergenwacht::orchestration::CheckExecutionRequest {
            target: target.clone(),
            budget,
            policy,
            caa_doh_endpoint: None,
            requested_instruments,
            auto_instruments: false,
            check_external: false,
            user_agent_comparison: false,
        },
    )
    .await;
    let mut diff = match &baseline {
        VerifyBaseline::File(base) => persistence::diff_reports(base, &current),
        VerifyBaseline::Stored(stored) => {
            persistence::diff_against_stored_baseline(stored, &current)
        }
    };
    let trimmed_rule = rule_filter.map(str::trim).filter(|s| !s.is_empty());
    if let Some(rule_id) = trimmed_rule {
        if let RuleVerificationCheck::NotEvaluated { reason } =
            check_rule_evaluated(&current, rule_id)
        {
            eprintln!("cannot verify rule `{rule_id}`: {reason}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
        filter_regression_by_rule(&mut diff, rule_id);
    }

    let lifecycles = if matches!(current.http, CollectorOutcome::Failed { .. }) {
        Vec::new()
    } else {
        let now_unix_secs = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
        .unwrap_or(i64::MAX);
        match persist_verification_lifecycles(
            &store_path,
            application,
            &diff,
            &expected_versions,
            now_unix_secs,
        )
        .await
        {
            Ok(records) => records,
            Err(err) => {
                eprintln!("warning: finding lifecycle updates were not persisted: {err}");
                Vec::new()
            }
        }
    };
    let screenshot_diffs = match screenshot_run_ids {
        Some((base_id, cur_id)) => load_screenshot_diffs(&store_path, base_id, cur_id).await,
        None => load_latest_screenshot_diffs(&store_path, target.as_str()).await,
    };
    if let Err(code) = emit_verify_output(&diff, &lifecycles, &screenshot_diffs, format, output) {
        return code;
    }
    verify_exit_code(&current, &diff)
}

fn verify_exit_code(
    current: &netzzwergenwacht::analysis::AuditReport,
    diff: &persistence::RegressionReport,
) -> ExitCode {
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

async fn load_latest_screenshot_diffs(
    store_path: &Path,
    url: &str,
) -> Vec<netzzwergenwacht::evidence_store::ScreenshotDiffEntry> {
    if !store_path.exists() {
        return Vec::new();
    }
    let Ok(store) = netzzwergenwacht::evidence_store::EvidenceStore::open(store_path).await else {
        return Vec::new();
    };
    let Ok(Some((base_id, cur_id))) = store.latest_screenshot_run_ids(url).await else {
        return Vec::new();
    };
    store
        .compare_run_screenshots(&base_id, &cur_id, 64)
        .await
        .unwrap_or_default()
}

async fn load_screenshot_diffs(
    store_path: &Path,
    baseline_run_id: &str,
    current_run_id: &str,
) -> Vec<netzzwergenwacht::evidence_store::ScreenshotDiffEntry> {
    let store = match netzzwergenwacht::evidence_store::EvidenceStore::open(store_path).await {
        Ok(s) => s,
        Err(err) => {
            eprintln!("warning: failed to open evidence store for screenshot diffs: {err}");
            return Vec::new();
        }
    };
    match store
        .compare_run_screenshots(baseline_run_id, current_run_id, 64)
        .await
    {
        Ok(entries) => entries,
        Err(err) => {
            eprintln!("warning: failed to compare run screenshots: {err}");
            Vec::new()
        }
    }
}

fn emit_verify_output(
    diff: &persistence::RegressionReport,
    lifecycles: &[netzzwergenwacht::remediation::LifecycleRecord],
    screenshot_diffs: &[netzzwergenwacht::evidence_store::ScreenshotDiffEntry],
    format: OutputFormat,
    output: Option<&Path>,
) -> Result<(), ExitCode> {
    let lc = lifecycle_counts(lifecycles);
    match format {
        OutputFormat::Json => match serde_json::to_string_pretty(diff) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("failed to serialise verification report: {err}");
                return Err(ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR));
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
            if !lifecycles.is_empty() {
                println!(
                    "Lifecycle: Verified: {} | Regressed: {} | Open: {} | Unverified: {}",
                    lc.verified, lc.regressed, lc.open, lc.unverified
                );
            }
        }
        OutputFormat::Markdown | OutputFormat::Llm => {
            println!("# NetzZwergenWacht Verification Report\n");
            println!("- **Target**: {}", diff.current_target);
            println!("- **Resolved**: {}", diff.summary.resolved_count);
            println!("- **Persisting**: {}", diff.summary.persisting_count);
            println!("- **Unverified**: {}", diff.summary.unverified_count);
            println!("- **New**: {}", diff.summary.new_count);
            if !lifecycles.is_empty() {
                println!("\n## Finding Lifecycle Sign-off\n");
                println!("| Verified | Regressed | Open | Unverified |");
                println!("| --- | --- | --- | --- |");
                println!(
                    "| {} | {} | {} | {} |",
                    lc.verified, lc.regressed, lc.open, lc.unverified
                );
            }
        }
        OutputFormat::Html => {
            let html = netzzwergenwacht::report_html::render_diff_html_with_context(
                diff,
                lifecycles,
                screenshot_diffs,
            );
            write_output_or_stdout(output, &html)?;
        }
        OutputFormat::Sarif
        | OutputFormat::Junit
        | OutputFormat::Github
        | OutputFormat::Sitemap
        | OutputFormat::Llms
        | OutputFormat::Handoff => {
            let sarif = netzzwergenwacht::report_sarif::render_diff_sarif(diff);
            write_output_or_stdout(output, &sarif)?;
        }
    }
    Ok(())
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
        _ => {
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

enum RuleVerificationCheck {
    Evaluated,
    NotEvaluated { reason: &'static str },
}

fn check_rule_evaluated(
    current: &netzzwergenwacht::analysis::AuditReport,
    rule_id: &str,
) -> RuleVerificationCheck {
    use netzzwergenwacht::domain::CheckStatus;
    let mut seen_skipped = false;
    let mut seen_unavailable = false;
    for check in current.analysers.iter().flat_map(|a| &a.checks) {
        match check {
            CheckStatus::Passed { rule_id: id, .. } | CheckStatus::Failed { rule_id: id, .. }
                if id.as_str() == rule_id =>
            {
                return RuleVerificationCheck::Evaluated;
            }
            CheckStatus::Skipped { rule_id: id, .. } if id.as_str() == rule_id => {
                seen_skipped = true;
            }
            CheckStatus::Unavailable { rule_id: id, .. } if id.as_str() == rule_id => {
                seen_unavailable = true;
            }
            _ => {}
        }
    }
    let reason = if seen_unavailable {
        "rule was unavailable under current verification collectors (pass --browser / --axe / --lighthouse if needed)"
    } else if seen_skipped {
        "rule was skipped during verification"
    } else {
        "rule ID was not emitted by any analyser (unknown or misspelled rule ID)"
    };
    RuleVerificationCheck::NotEvaluated { reason }
}

fn filter_regression_by_rule(diff: &mut persistence::RegressionReport, rule_id: &str) {
    let keep = |f: &netzzwergenwacht::domain::Finding| f.rule_id.as_str() == rule_id;
    diff.new_findings.retain(keep);
    diff.persisting_findings.retain(keep);
    diff.resolved_findings.retain(keep);
    diff.unverified_findings.retain(keep);
    diff.changed_findings.retain(keep);
    diff.worsened_findings.retain(keep);
    diff.improved_findings.retain(keep);
    diff.reintroduced_findings.retain(keep);
    diff.summary.new_count = diff.new_findings.len();
    diff.summary.persisting_count = diff.persisting_findings.len();
    diff.summary.resolved_count = diff.resolved_findings.len();
    diff.summary.unverified_count = diff.unverified_findings.len();
    diff.summary.changed_count = diff.changed_findings.len();
    diff.summary.worsened_count = diff.worsened_findings.len();
    diff.summary.improved_count = diff.improved_findings.len();
    diff.summary.reintroduced_count = diff.reintroduced_findings.len();
}

struct LifecycleCounts {
    verified: usize,
    regressed: usize,
    open: usize,
    unverified: usize,
}

fn lifecycle_counts(records: &[netzzwergenwacht::remediation::LifecycleRecord]) -> LifecycleCounts {
    use netzzwergenwacht::remediation::FindingLifecycleState;
    let mut counts = LifecycleCounts {
        verified: 0,
        regressed: 0,
        open: 0,
        unverified: 0,
    };
    for rec in records {
        match rec.state {
            FindingLifecycleState::Verified => counts.verified += 1,
            FindingLifecycleState::Regressed => counts.regressed += 1,
            FindingLifecycleState::Unverified => counts.unverified += 1,
            FindingLifecycleState::Open
            | FindingLifecycleState::Claimed
            | FindingLifecycleState::FixedPendingVerification => counts.open += 1,
            FindingLifecycleState::Waived => {}
        }
    }
    counts
}

use netzzwergenwacht::application::{persist_verification_lifecycles, snapshot_lifecycle_versions};

pub(crate) async fn verify_command(args: VerifyArgs) -> ExitCode {
    let VerifyArgs {
        baseline,
        latest: _,
        url,
        allow_private,
        format,
        output,
        rule,
        baseline_run_id,
        current_run_id,
        browser,
        axe,
        lighthouse,
    } = args;
    let screenshot_run_ids = match (baseline_run_id.as_deref(), current_run_id.as_deref()) {
        (Some(base), Some(cur)) => Some((base, cur)),
        _ => None,
    };
    run_verify(
        baseline.as_deref(),
        &url,
        allow_private,
        format,
        output.as_deref(),
        rule.as_deref(),
        screenshot_run_ids,
        VerifyInstruments {
            browser,
            axe,
            lighthouse,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use netzzwergenwacht::domain::{
        Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
        FindingFingerprint, FindingKind, RuleId, Severity,
    };
    use netzzwergenwacht::remediation::FindingLifecycleState;

    fn sample_finding(fp: &str, rule_id: &'static str) -> Finding {
        Finding {
            fingerprint: FindingFingerprint(fp.to_owned()),
            rule_id: RuleId::new(rule_id),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Test finding".to_owned(),
            summary: "Summary".to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                "header=missing",
            )],
            remediation: None,
        }
    }

    #[tokio::test]
    async fn verify_persists_lifecycle_transitions_and_filters_by_rule() {
        let dir = std::env::temp_dir().join(format!(
            "nzw-verify-lifecycle-{}",
            netzzwergenwacht::orchestration::unique_run_id("test")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("evidence.db");

        let mut diff = sample_diff(
            vec![sample_finding("fp-keep", "sec.headers.xfo")],
            vec![sample_finding("fp-fix", "sec.headers.csp")],
            vec![sample_finding("fp-unv", "a11y.doc.lang")],
        );
        filter_regression_by_rule(&mut diff, "sec.headers.csp");
        assert_eq!(diff.summary.resolved_count, 1);
        assert_eq!(diff.summary.persisting_count, 0);
        assert_eq!(diff.summary.unverified_count, 0);

        let expected = std::collections::BTreeMap::new();
        persist_verification_lifecycles(
            &store_path,
            "example.org",
            &diff,
            &expected,
            1_700_000_001,
        )
        .await
        .unwrap();
        let store = netzzwergenwacht::evidence_store::EvidenceStore::open(&store_path)
            .await
            .unwrap();
        let verified = store
            .load_finding_lifecycle("example.org", "fp-fix")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(verified.state, FindingLifecycleState::Verified);
        assert!(
            store
                .load_finding_lifecycle("example.org", "fp-keep")
                .await
                .unwrap()
                .is_none()
        );

        // Subsequent reproduction after Verified transitions to Regressed while keeping history.
        let regressed_diff = persistence::RegressionReport {
            resolved_findings: Vec::new(),
            persisting_findings: vec![sample_finding("fp-fix", "sec.headers.csp")],
            summary: persistence::RegressionSummary {
                persisting_count: 1,
                resolved_count: 0,
                ..diff.summary
            },
            ..diff
        };
        let current_versions = snapshot_lifecycle_versions(&store_path, "example.org")
            .await
            .unwrap();
        let records = persist_verification_lifecycles(
            &store_path,
            "example.org",
            &regressed_diff,
            &current_versions,
            1_700_000_002,
        )
        .await
        .unwrap();
        assert_eq!(records.len(), 1);
        let shot_diff = sample_shot_diff();
        let html = netzzwergenwacht::report_html::render_diff_html_with_context(
            &regressed_diff,
            &records,
            &shot_diff,
        );
        assert!(html.contains("Finding Lifecycle Sign-off"));
        assert!(html.contains("regressed"));
        assert!(html.contains("Visual Screenshot Diff"));
        assert!(html.contains("1.00%"));
        assert!(html.contains("10,20,100,50"));
        let regressed = store
            .load_finding_lifecycle("example.org", "fp-fix")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(regressed.state, FindingLifecycleState::Regressed);
        assert!(regressed.was_ever_verified());
        assert_eq!(regressed.history.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_diff(
        persisting: Vec<Finding>,
        resolved: Vec<Finding>,
        unverified: Vec<Finding>,
    ) -> persistence::RegressionReport {
        let summary = persistence::RegressionSummary {
            new_count: 0,
            persisting_count: persisting.len(),
            resolved_count: resolved.len(),
            unverified_count: unverified.len(),
            changed_count: 0,
            worsened_count: 0,
            improved_count: 0,
            reintroduced_count: 0,
        };
        persistence::RegressionReport {
            baseline_target: "https://example.org/".to_owned(),
            current_target: "https://example.org/".to_owned(),
            baseline_captured_at_unix_secs: 1,
            current_captured_at_unix_secs: 2,
            not_comparable_reason: None,
            new_findings: Vec::new(),
            persisting_findings: persisting,
            resolved_findings: resolved,
            unverified_findings: unverified,
            changed_findings: Vec::new(),
            worsened_findings: Vec::new(),
            improved_findings: Vec::new(),
            reintroduced_findings: Vec::new(),
            summary,
            rendered_text: None,
        }
    }

    #[tokio::test]
    async fn stale_expected_version_is_refused() {
        let dir = std::env::temp_dir().join(format!(
            "nzw-verify-stale-{}",
            netzzwergenwacht::orchestration::unique_run_id("test")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("evidence.db");
        let diff = sample_diff(
            Vec::new(),
            vec![sample_finding("fp-fix", "sec.headers.csp")],
            Vec::new(),
        );
        let empty = std::collections::BTreeMap::new();
        persist_verification_lifecycles(&store_path, "example.org", &diff, &empty, 1_700_000_001)
            .await
            .unwrap();
        let stale = std::collections::BTreeMap::from([("fp-fix".to_owned(), 999)]);
        let err = persist_verification_lifecycles(
            &store_path,
            "example.org",
            &diff,
            &stale,
            1_700_000_002,
        )
        .await
        .expect_err("stale expected evidence_version must be refused");
        assert!(
            err.contains("evidence version") || err.contains("mutated"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_rule_evaluated_rejects_unknown_skipped_and_unavailable_rules() {
        use netzzwergenwacht::domain::{AnalyserResult, CheckStatus, EvidenceLevel, RuleId};
        let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
        let report = netzzwergenwacht::analysis::AuditReport {
            schema_version: netzzwergenwacht::analysis::REPORT_SCHEMA_VERSION.to_owned(),
            target,
            captured_at_unix_secs: 1,
            http: CollectorOutcome::Skipped {
                reason: "fixture".to_owned(),
            },
            level2_collectors: Vec::new(),
            rendered_history: None,
            ai_synthesis: None,
            store_error: None,
            cancelled: false,
            analysers: vec![AnalyserResult {
                dwarf_id: netzzwergenwacht::brigade::DwarfId::Sicherheits,
                findings: Vec::new(),
                checks: vec![
                    CheckStatus::passed("sec.headers.csp", EvidenceLevel::Source),
                    CheckStatus::Skipped {
                        rule_id: RuleId::new("sec.tls.hsts"),
                        evidence_level: EvidenceLevel::Source,
                        reason: "skipped".to_owned(),
                    },
                    CheckStatus::unavailable(
                        "browser.console.errors",
                        EvidenceLevel::Rendered,
                        "no browser",
                    ),
                ],
            }],
            summary: netzzwergenwacht::analysis::AuditSummary::default(),
        };
        assert!(matches!(
            check_rule_evaluated(&report, "sec.headers.csp"),
            RuleVerificationCheck::Evaluated
        ));
        assert!(matches!(
            check_rule_evaluated(&report, "sec.headrs.csp"),
            RuleVerificationCheck::NotEvaluated { reason } if reason.contains("unknown")
        ));
        assert!(matches!(
            check_rule_evaluated(&report, "sec.tls.hsts"),
            RuleVerificationCheck::NotEvaluated { reason } if reason.contains("skipped")
        ));
        assert!(matches!(
            check_rule_evaluated(&report, "browser.console.errors"),
            RuleVerificationCheck::NotEvaluated { reason } if reason.contains("unavailable")
        ));
    }

    #[test]
    fn resolve_verify_instruments_auto_detects_from_file_and_stored_baselines() {
        use netzzwergenwacht::adapters::DiagnosticInstrument;
        use netzzwergenwacht::analysis::{Level2Collector, Level2CollectorStatus};
        use netzzwergenwacht::domain::CollectorState;

        let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
        let file_report = netzzwergenwacht::analysis::AuditReport {
            schema_version: netzzwergenwacht::analysis::REPORT_SCHEMA_VERSION.to_owned(),
            target,
            captured_at_unix_secs: 1,
            http: CollectorOutcome::Skipped {
                reason: "fixture".to_owned(),
            },
            level2_collectors: vec![
                Level2CollectorStatus {
                    collector: Level2Collector::Browser,
                    state: CollectorState::Captured,
                    detail: None,
                },
                Level2CollectorStatus {
                    collector: Level2Collector::Axe,
                    state: CollectorState::Skipped,
                    detail: None,
                },
            ],
            rendered_history: None,
            ai_synthesis: None,
            store_error: None,
            cancelled: false,
            analysers: Vec::new(),
            summary: netzzwergenwacht::analysis::AuditSummary::default(),
        };
        let detected_file = resolve_verify_instruments(
            &VerifyBaseline::File(Box::new(file_report)),
            false,
            false,
            true,
        );
        assert!(detected_file.contains(&DiagnosticInstrument::Browser));
        assert!(detected_file.contains(&DiagnosticInstrument::Lighthouse));
        assert!(!detected_file.contains(&DiagnosticInstrument::Axe));

        let stored = netzzwergenwacht::evidence_store::StoredAuditBaseline {
            run_id: "r1".to_owned(),
            seed_url: "https://example.org/".to_owned(),
            recorded_at_unix_secs: 1,
            findings: Vec::new(),
            evaluated_rules: std::collections::BTreeSet::from([
                "a11y.rendered.contrast".to_owned(),
                "a11y.axe.color_contrast".to_owned(),
            ]),
        };
        let detected_stored =
            resolve_verify_instruments(&VerifyBaseline::Stored(stored), false, false, false);
        assert!(detected_stored.contains(&DiagnosticInstrument::Browser));
        assert!(detected_stored.contains(&DiagnosticInstrument::Axe));
        assert!(!detected_stored.contains(&DiagnosticInstrument::Lighthouse));
    }

    fn sample_shot_diff() -> Vec<netzzwergenwacht::evidence_store::ScreenshotDiffEntry> {
        vec![netzzwergenwacht::evidence_store::ScreenshotDiffEntry {
            url: "https://example.org/".to_owned(),
            viewport_kind: netzzwergenwacht::evidence_store::ScreenshotViewportKind::Viewport,
            status: netzzwergenwacht::evidence_store::ScreenshotDiffStatus::Changed {
                baseline_sha256: "aaa".to_owned(),
                current_sha256: "bbb".to_owned(),
                byte_delta: 42,
                pixel_diff: Some(netzzwergenwacht::evidence_store::VisualPixelDiff {
                    baseline_width: 1280,
                    baseline_height: 720,
                    current_width: 1280,
                    current_height: 720,
                    dimensions_changed: false,
                    compared_pixels: 921_600,
                    changed_pixels: 9_216,
                    changed_ratio_bps: 100,
                    changed_bbox: Some([10, 20, 100, 50]),
                }),
            },
        }]
    }
}
