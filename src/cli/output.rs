//! Rendering of reports to the terminal and to files.

use netzzwergenwacht::analysis::{self, AuditReport};
use netzzwergenwacht::brigade::{self, DwarfId, MOTTO};
use netzzwergenwacht::config::{self, PolicyEvaluation};
use netzzwergenwacht::domain::{
    AnalyserResult, CheckStatus, CollectorOutcome, Measurement, Severity,
};
use netzzwergenwacht::persistence::{RegressionReport, RenderedTextDiff};
use netzzwergenwacht::scan_report::{self, ScanReport, format_fix_first_table};
use std::path::Path;
use std::process::ExitCode;

use super::args::{
    AudienceArg, EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_FINDINGS, EXIT_OK, OutputFormat,
};
use super::batch::BatchReport;

pub(crate) fn render_stored_patrol(
    patrol: &netzzwergenwacht::patrol::PatrolReport,
    raw: &str,
    format: OutputFormat,
    role: netzzwergenwacht::investigation::RolePerspective,
) -> ExitCode {
    match format {
        OutputFormat::Json => println!("{raw}"),
        OutputFormat::Markdown | OutputFormat::Llm => {
            println!(
                "{}",
                netzzwergenwacht::patrol::render_patrol_markdown(patrol, role)
            );
        }
        OutputFormat::Text => {
            println!(
                "NETZZWERGENWACHT — Stored Patrol #{} ({MOTTO})",
                patrol.patrol_number
            );
            println!("Target: {}", patrol.target.as_str());
            println!("Summary: {}", patrol.executive_summary);
            println!("Coverage: {}", patrol.coverage_summary);
        }
        OutputFormat::Html => {
            let md = netzzwergenwacht::patrol::render_patrol_markdown(patrol, role);
            println!(
                "{}",
                netzzwergenwacht::report_html::wrap_preformatted_html(
                    &format!("Stored Patrol #{}", patrol.patrol_number),
                    &md,
                )
            );
        }
        OutputFormat::Sarif
        | OutputFormat::Junit
        | OutputFormat::Github
        | OutputFormat::Sitemap
        | OutputFormat::Llms
        | OutputFormat::Handoff => {
            eprintln!(
                "format `{format:?}` is not supported for stored patrol reports (use text, json, markdown, llm or html)"
            );
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    }
    ExitCode::from(EXIT_OK)
}

pub(crate) fn render_portfolio_patrol(
    portfolio: &netzzwergenwacht::patrol::portfolio::PortfolioPatrolReport,
    format: OutputFormat,
) -> ExitCode {
    match format {
        OutputFormat::Json => match serde_json::to_string_pretty(portfolio) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("failed to serialise portfolio report: {err}");
                return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
            }
        },
        OutputFormat::Text | OutputFormat::Markdown | OutputFormat::Llm => {
            println!(
                "NETZZWERGENWACHT — Portfolio Patrol ({MOTTO}) | Apps: {} | Succeeded: {} | Quiet: {} | Escalated: {}",
                portfolio.total_applications,
                portfolio.succeeded_count,
                portfolio.quiet_count,
                portfolio.escalated_count
            );
            for o in &portfolio.outcomes {
                if let Some(r) = &o.report {
                    println!(
                        "  - [{}] ({:?}) {}",
                        o.id, o.criticality, r.executive_summary
                    );
                } else if let Some(err) = &o.error {
                    println!("  - [{}] ({:?}) ERROR: {err}", o.id, o.criticality);
                }
            }
        }
        OutputFormat::Html => {
            let summary = format!(
                "Apps: {} | Succeeded: {} | Quiet: {} | Escalated: {}",
                portfolio.total_applications,
                portfolio.succeeded_count,
                portfolio.quiet_count,
                portfolio.escalated_count
            );
            println!(
                "{}",
                netzzwergenwacht::report_html::wrap_preformatted_html("Portfolio Patrol", &summary)
            );
        }
        OutputFormat::Sarif
        | OutputFormat::Junit
        | OutputFormat::Github
        | OutputFormat::Sitemap
        | OutputFormat::Llms
        | OutputFormat::Handoff => {
            eprintln!(
                "format `{format:?}` is not supported for portfolio patrol reports (use text, json, markdown, llm or html)"
            );
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    }
    if portfolio.succeeded_count < portfolio.total_applications {
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    } else if portfolio.quiet_count == portfolio.total_applications {
        ExitCode::from(EXIT_OK)
    } else {
        ExitCode::from(EXIT_FINDINGS)
    }
}

pub(crate) fn print_investigation_text(
    report: &netzzwergenwacht::investigation::InvestigationReport,
    show_events: bool,
) {
    println!(
        "NETZZWERGENWACHT — KommandantZwerg Investigation [{}] ({MOTTO})",
        report.id.0
    );
    println!(
        "Target: {} | State: {:?} | Readiness: {:?} | Tools: {}/{} | LLM turns: {}/{}",
        report.target.as_str(),
        report.state,
        report.release_readiness.state,
        report.ledger.tool_calls_used,
        report.ledger.budget.max_tool_calls,
        report.ledger.llm_turns_used,
        report.ledger.budget.max_llm_turns,
    );
    println!("\nExecutive Brief:");
    println!("  Assessment: {}", report.executive_brief.assessment);
    println!("  Coverage: {}", report.executive_brief.coverage_summary);
    println!("  Confidence: {}", report.executive_brief.confidence_note);
    for hyp in &report.hypotheses {
        println!(
            "\nHypothesis [{}] ({:?}): {} -> tool `{}`",
            hyp.id, hyp.status, hyp.proposed_explanation, hyp.requested_tool
        );
        if let Some(summary) = &hyp.evaluation_summary {
            println!("  Evaluation: {summary}");
        }
    }
    if !report.remediation_tasks.is_empty() {
        println!("\nBacklog Remediation Tasks:");
        for task in &report.remediation_tasks {
            println!("  - [{}] ({:?}) {}", task.id, task.priority, task.title);
        }
    }
    if show_events && !report.events.is_empty() {
        println!("\nExecution Events:");
        for ev in &report.events {
            println!("  - {ev:?}");
        }
    }
    println!("\nConclusion: {}", report.conclusion);
}

/// Renders an autonomous patrol report in the requested format.
///
/// Returns text without a trailing newline, so callers print it with `println!`.
pub(crate) fn render_patrol(
    report: &netzzwergenwacht::patrol::PatrolReport,
    format: OutputFormat,
    audience: AudienceArg,
) -> Result<String, String> {
    Ok(match format {
        OutputFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|err| format!("failed to serialise patrol report: {err}"))?,
        OutputFormat::Markdown | OutputFormat::Llm => {
            netzzwergenwacht::patrol::render_patrol_markdown(report, audience.into())
        }
        OutputFormat::Text => {
            let mut lines = vec![
                format!(
                    "NETZZWERGENWACHT — Autonomous Patrol #{} ({MOTTO})",
                    report.patrol_number
                ),
                format!("Target: {}", report.target.as_str()),
                format!("Summary: {}", report.executive_summary),
                format!("Coverage: {}", report.coverage_summary),
            ];
            if !report.anomalies.is_empty() {
                lines.push(format!("\nAnomalies ({}):", report.anomalies.len()));
                for a in &report.anomalies {
                    lines.push(format!("  - [{}] ({:?}) {}", a.id, a.severity, a.summary));
                }
            }
            lines.join("\n")
        }
        OutputFormat::Html => {
            let md = netzzwergenwacht::patrol::render_patrol_markdown(report, audience.into());
            netzzwergenwacht::report_html::wrap_preformatted_html(
                &format!("Autonomous Patrol #{}", report.patrol_number),
                &md,
            )
        }
        OutputFormat::Sarif
        | OutputFormat::Junit
        | OutputFormat::Github
        | OutputFormat::Sitemap
        | OutputFormat::Llms
        | OutputFormat::Handoff => {
            return Err(format!(
                "format `{format:?}` is not supported for `nzw patrol` (use text, json, markdown, llm or html)"
            ));
        }
    })
}

/// Renders a scan result in the requested format.
///
/// Pure with respect to the process: it returns the text instead of printing it, so every
/// format can be tested without spawning the binary.
pub(crate) fn render_scan(
    report: &ScanReport,
    summary: &netzzwergenwacht::discovery::CrawlSummary,
    format: OutputFormat,
    fail_on_severity: Option<netzzwergenwacht::domain::Severity>,
) -> Result<String, serde_json::Error> {
    Ok(match format {
        OutputFormat::Json => serde_json::to_string_pretty(report)?,
        OutputFormat::Text => report.render_lines().join("\n"),
        OutputFormat::Markdown => scan_report::markdown::render(report),
        OutputFormat::Html => netzzwergenwacht::report_html::render_scan_html(
            &netzzwergenwacht::report_html::ScanHtmlInput {
                run_id: &report.run_id,
                application: &report.application,
                seed_url: &report.seed_url,
                coverage: &report.coverage,
                resources: &report.resources,
                systemic_issues: &report.systemic_issues,
                graph_results: &report.graph_results,
                quality_assessment: &report.quality_assessment,
                stored_at: report.stored_at.as_deref(),
            },
        ),
        OutputFormat::Sarif => netzzwergenwacht::report_sarif::render_scan_sarif_with_graph(
            &report.seed_url,
            &report.systemic_issues,
            &report.graph_results,
        ),
        OutputFormat::Llm => netzzwergenwacht::report_llm::render_scan_llm(
            &report.seed_url,
            summary,
            &report.quality_assessment,
        ),
        OutputFormat::Junit => {
            let waived: Vec<&str> = report
                .acceptance
                .waived
                .iter()
                .map(|w| w.fingerprint.as_str())
                .collect();
            netzzwergenwacht::report_ci::render_scan_junit_with_policy(
                summary,
                fail_on_severity,
                &waived,
            )
        }
        OutputFormat::Github => {
            netzzwergenwacht::report_ci::render_scan_github_annotations(summary)
        }
        OutputFormat::Sitemap => netzzwergenwacht::report_ci::render_scan_sitemap_xml(summary),
        OutputFormat::Llms => netzzwergenwacht::report_ci::render_scan_llms_txt(summary),
        OutputFormat::Handoff => {
            let batches = netzzwergenwacht::remediation::build_scan_handoff_batches(
                &report.seed_url,
                summary,
            );
            netzzwergenwacht::remediation::render_handoff_batches_markdown(
                &report.seed_url,
                &batches,
            )
        }
    })
}

/// Writes `text` followed by a newline to stdout.
///
/// Treats [`std::io::ErrorKind::BrokenPipe`] as a benign early close and returns `false`
/// so callers stop writing instead of panicking with exit code `101`.
pub(crate) fn stdout_writeln(text: &str) -> bool {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    match out
        .write_all(text.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
    {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => false,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "failed to write stdout: {err}");
            false
        }
    }
}

pub(crate) fn write_output_or_stdout(output: Option<&Path>, content: &str) -> Result<(), ExitCode> {
    if let Some(path) = output {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            eprintln!("failed to create directory {}: {err}", parent.display());
            return Err(ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR));
        }
        if let Err(err) = std::fs::write(path, content) {
            eprintln!("failed to write {}: {err}", path.display());
            return Err(ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR));
        }
        eprintln!("wrote report to {}", path.display());
        Ok(())
    } else {
        let _ = stdout_writeln(content);
        Ok(())
    }
}

pub(crate) fn render_handoff_json(
    report: &analysis::AuditReport,
    source_repo: Option<&Path>,
) -> Result<String, String> {
    let mut handoffs = netzzwergenwacht::remediation::build_audit_handoffs(report, 0, false);
    if let Some(repo_root) = source_repo {
        let corr = netzzwergenwacht::source_correlation::correlate_handoffs(
            repo_root,
            &handoffs,
            netzzwergenwacht::source_correlation::CorrelationBudget::default(),
        )
        .map_err(|err| {
            format!(
                "source correlation failed for {}: {err}",
                repo_root.display()
            )
        })?;
        let by_id: std::collections::HashMap<_, _> = corr.correlations.into_iter().collect();
        for handoff in &mut handoffs {
            if let Some(matches) = by_id.get(&handoff.finding_id.0) {
                handoff.source_correlations =
                    netzzwergenwacht::source_correlation::to_handoff_refs(matches);
            }
        }
    }
    serde_json::to_string_pretty(&handoffs)
        .map_err(|err| format!("failed to serialise handoff JSON: {err}"))
}

pub(crate) fn emit_handoff_output(
    report: &analysis::AuditReport,
    source_repo: Option<&Path>,
    output: Option<&Path>,
    code: ExitCode,
) -> ExitCode {
    match render_handoff_json(report, source_repo) {
        Ok(json) => match write_output_or_stdout(output, &json) {
            Ok(()) => code,
            Err(err_code) => err_code,
        },
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
        }
    }
}

pub(crate) fn emit_audit_output(
    report: &analysis::AuditReport,
    eval: &config::PolicyEvaluation,
    assessment: &analysis::assessment::QualityAssessment,
    format: OutputFormat,
    output: Option<&Path>,
    code: ExitCode,
    fail_on_severity: Option<netzzwergenwacht::domain::Severity>,
) -> ExitCode {
    match format {
        OutputFormat::Json => match serde_json::to_string_pretty(report) {
            Ok(json) => match write_output_or_stdout(output, &json) {
                Ok(()) => code,
                Err(err_code) => err_code,
            },
            Err(err) => {
                eprintln!("failed to serialise JSON report: {err}");
                ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
            }
        },
        OutputFormat::Text | OutputFormat::Markdown => {
            print_text_report(report, eval, assessment);
            if let Some(syn) = &report.ai_synthesis {
                print_ai_synthesis(syn);
            }
            code
        }
        OutputFormat::Llm | OutputFormat::Sitemap | OutputFormat::Llms => {
            let llm = netzzwergenwacht::report_llm::render_audit_llm(report, assessment);
            match write_output_or_stdout(output, &llm) {
                Ok(()) => code,
                Err(err_code) => err_code,
            }
        }
        OutputFormat::Html => {
            let html = netzzwergenwacht::report_html::render_audit_html(report, assessment);
            match write_output_or_stdout(output, &html) {
                Ok(()) => code,
                Err(err_code) => err_code,
            }
        }
        OutputFormat::Sarif => {
            let sarif = netzzwergenwacht::report_sarif::render_audit_sarif(report);
            match write_output_or_stdout(output, &sarif) {
                Ok(()) => code,
                Err(err_code) => err_code,
            }
        }
        OutputFormat::Junit => {
            let waived: Vec<&str> = eval.waived.iter().map(|w| w.fingerprint.as_str()).collect();
            let xml = netzzwergenwacht::report_ci::render_audit_junit_with_policy(
                report,
                fail_on_severity,
                &waived,
            );
            match write_output_or_stdout(output, &xml) {
                Ok(()) => code,
                Err(err_code) => err_code,
            }
        }
        OutputFormat::Handoff => emit_handoff_output(report, None, output, code),
        OutputFormat::Github => {
            let ann = netzzwergenwacht::report_ci::render_audit_github_annotations(report);
            match write_output_or_stdout(output, &ann) {
                Ok(()) => code,
                Err(err_code) => err_code,
            }
        }
    }
}

pub(crate) fn render_audit_ci_or_llm(audit: &AuditReport, format: OutputFormat) -> String {
    match format {
        OutputFormat::Junit => netzzwergenwacht::report_ci::render_audit_junit(audit),
        OutputFormat::Github => netzzwergenwacht::report_ci::render_audit_github_annotations(audit),
        OutputFormat::Handoff => {
            let handoffs = netzzwergenwacht::remediation::build_audit_handoffs(audit, 0, false);
            serde_json::to_string_pretty(&handoffs)
                .unwrap_or_else(|err| format!("{{\"error\":\"{err}\"}}"))
        }
        _ => {
            let assessment = netzzwergenwacht::analysis::assessment::assess_audit_report(audit);
            netzzwergenwacht::report_llm::render_audit_llm(audit, &assessment)
        }
    }
}

pub(crate) fn print_ai_synthesis(syn: &netzzwergenwacht::intelligence::AiSynthesis) {
    println!(
        "\nKommandantZwerg (advisory AI synthesis, model={}):",
        syn.model
    );
    println!("  {}", syn.executive_summary);
    for (idx, action) in syn.prioritised_actions.iter().enumerate() {
        println!("  {}. {action}", idx + 1);
    }
    for corr in &syn.correlations {
        println!("  - [AI] {}: {}", corr.title, corr.summary);
    }
}

pub(crate) fn render_batch_report(
    batch_report: &BatchReport,
    format: OutputFormat,
    output: Option<&Path>,
    code: ExitCode,
) -> ExitCode {
    match format {
        OutputFormat::Json => match serde_json::to_string_pretty(batch_report) {
            Ok(json) => match write_output_or_stdout(output, &json) {
                Ok(()) => code,
                Err(err_code) => err_code,
            },
            Err(err) => {
                eprintln!("failed to serialise batch JSON: {err}");
                ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
            }
        },
        OutputFormat::Text | OutputFormat::Markdown | OutputFormat::Llm => {
            println!("NETZZWERGENWACHT BATCH AUDIT");
            println!(
                "Targets: {} total, {} completed, {} invalid\n",
                batch_report.total_targets, batch_report.completed, batch_report.failed_targets
            );
            for err in &batch_report.target_errors {
                println!("  [INVALID] {} -> {}", err.raw_target, err.error);
            }
            for item in &batch_report.items {
                let status = if item.policy.passed { "PASS" } else { "FAIL" };
                println!(
                    "  [{}] {} (C:{} H:{} M:{} L:{})",
                    status,
                    item.report.target.as_str(),
                    item.report.summary.critical_findings,
                    item.report.summary.high_findings,
                    item.report.summary.medium_findings,
                    item.report.summary.low_findings,
                );
            }
            code
        }
        OutputFormat::Html => {
            let errors: Vec<netzzwergenwacht::report_html::BatchHtmlError<'_>> = batch_report
                .target_errors
                .iter()
                .map(|e| netzzwergenwacht::report_html::BatchHtmlError {
                    raw_target: &e.raw_target,
                    error: &e.error,
                })
                .collect();
            let items: Vec<netzzwergenwacht::report_html::BatchHtmlItem<'_>> = batch_report
                .items
                .iter()
                .map(|i| netzzwergenwacht::report_html::BatchHtmlItem {
                    report: &i.report,
                    passed: i.policy.passed,
                })
                .collect();
            let html = netzzwergenwacht::report_html::render_batch_html(
                batch_report.total_targets,
                batch_report.completed,
                batch_report.failed_targets,
                &errors,
                &items,
            );
            match write_output_or_stdout(output, &html) {
                Ok(()) => code,
                Err(err_code) => err_code,
            }
        }
        OutputFormat::Sarif
        | OutputFormat::Junit
        | OutputFormat::Github
        | OutputFormat::Sitemap
        | OutputFormat::Llms
        | OutputFormat::Handoff => {
            let reports: Vec<&AuditReport> = batch_report.items.iter().map(|i| &i.report).collect();
            let sarif = netzzwergenwacht::report_sarif::render_batch_sarif(&reports);
            match write_output_or_stdout(output, &sarif) {
                Ok(()) => code,
                Err(err_code) => err_code,
            }
        }
    }
}

pub(crate) fn print_diff_report(diff: &RegressionReport) {
    println!("NETZZWERGENWACHT REGRESSION DIFF");
    println!("Baseline: {}", diff.baseline_target);
    println!("Current:  {}", diff.current_target);
    println!(
        "Summary:  {} new, {} persisting, {} resolved",
        diff.summary.new_count, diff.summary.persisting_count, diff.summary.resolved_count
    );

    if let Some(rendered) = &diff.rendered_text {
        match rendered {
            RenderedTextDiff::Compared {
                changed_count,
                unchanged_count,
                not_comparable_count,
                reasons,
                ..
            } => {
                println!(
                    "Rendered text: {changed_count} changed, {unchanged_count} unchanged, {not_comparable_count} not comparable"
                );
                for (reason, count) in reasons {
                    println!("  {reason}: {count}");
                }
            }
            RenderedTextDiff::Unavailable { reason } => {
                println!("Rendered text unavailable: {reason}");
            }
        }
    }

    if !diff.new_findings.is_empty() {
        println!("\nNew findings:");
        for f in &diff.new_findings {
            println!(
                "  + [{:?}] ({}) {}",
                f.severity,
                f.rule_id.as_str(),
                f.title
            );
        }
    }
    if !diff.resolved_findings.is_empty() {
        println!("\nResolved findings:");
        for f in &diff.resolved_findings {
            println!(
                "  - [{:?}] ({}) {}",
                f.severity,
                f.rule_id.as_str(),
                f.title
            );
        }
    }
}

pub(crate) fn print_text_report(
    report: &AuditReport,
    eval: &PolicyEvaluation,
    assessment: &netzzwergenwacht::analysis::assessment::QualityAssessment,
) {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "NETZZWERGENWACHT");
    let _ = writeln!(out, "Die Zwergenbrigade\n");
    let _ = writeln!(out, "Target: {}", report.target.as_str());

    if let CollectorOutcome::Failed { error } = &report.http {
        let _ = writeln!(out, "Collection: FAILED ({error})");
    } else if let CollectorOutcome::Partial { warnings, .. } = &report.http {
        let _ = writeln!(out, "Collection: PARTIAL ({})", warnings.join("; "));
    }

    out.push('\n');
    for analyser in &report.analysers {
        let profile = brigade::profile(analyser.dwarf_id);
        let (badge, headline) = summarise_analyser(report, analyser);
        let _ = writeln!(
            out,
            "[{:<20}]  {:<4}  {}",
            profile.display_name, badge, headline
        );
    }

    let _ = writeln!(
        out,
        "\nChecks: {} passed, {} failed, {} skipped, {} unavailable",
        report.summary.passed_checks,
        report.summary.failed_checks,
        report.summary.skipped_checks,
        report.summary.unavailable_checks,
    );
    let _ = writeln!(
        out,
        "Findings: {} critical, {} high, {} medium, {} low, {} info",
        report.summary.critical_findings,
        report.summary.high_findings,
        report.summary.medium_findings,
        report.summary.low_findings,
        report.summary.info_findings,
    );
    if !eval.passed {
        let _ = writeln!(out, "Policy Gate: FAILED ({})", eval.violations.join("; "));
    }
    let _ = writeln!(
        out,
        "Quality Assessment: {}",
        assessment.overall_verdict.badge()
    );
    for dom in &assessment.domains {
        if dom.verdict != netzzwergenwacht::analysis::assessment::DomainVerdict::NotApplicable {
            let _ = writeln!(
                out,
                "  - {:<20} {:<6} {}",
                dom.domain.label(),
                dom.verdict.badge(),
                dom.rationale
            );
        }
    }
    if !assessment.fix_first.is_empty() {
        out.push('\n');
        for line in format_fix_first_table(&assessment.fix_first) {
            let _ = writeln!(out, "{line}");
        }
    }

    for analyser in &report.analysers {
        if analyser.findings.is_empty() {
            continue;
        }
        let profile = brigade::profile(analyser.dwarf_id);
        let _ = writeln!(out, "\n[{}]", profile.display_name);
        for finding in &analyser.findings {
            let _ = writeln!(
                out,
                "  - [{:?}] ({}) {}",
                finding.severity,
                finding.rule_id.as_str(),
                finding.title
            );
            if finding.severity >= Severity::High
                && let Some(fix) = &finding.remediation
            {
                let _ = writeln!(out, "      Fix: {fix}");
            }
        }
    }

    let _ = writeln!(out, "\nThe dwarfs have spoken. Evidence attached.\n");
    let _ = write!(out, "{MOTTO}");
    let _ = stdout_writeln(&out);
}

pub(crate) fn summarise_analyser(
    report: &AuditReport,
    analyser: &AnalyserResult,
) -> (&'static str, String) {
    let all_skipped = analyser.checks.iter().all(|c| {
        matches!(
            c,
            CheckStatus::Skipped { .. } | CheckStatus::Unavailable { .. }
        )
    });
    if all_skipped && analyser.findings.is_empty() {
        let reason = analyser
            .checks
            .first()
            .and_then(|c| match c {
                CheckStatus::Skipped { reason, .. } | CheckStatus::Unavailable { reason, .. } => {
                    Some(reason.clone())
                }
                _ => None,
            })
            .unwrap_or_else(|| "Checks skipped".to_owned());
        return ("SKIP", reason);
    }

    if let Some(worst) = analyser.findings.iter().max_by_key(|f| f.severity) {
        let badge = match worst.severity {
            Severity::Critical | Severity::High => "FAIL",
            Severity::Medium | Severity::Low => "WARN",
            Severity::Info => "INFO",
        };
        return (badge, worst.title.clone());
    }

    let detail = match analyser.dwarf_id {
        DwarfId::Netz => match &report.http {
            CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
                format!("HTTP {}", data.status_code)
            }
            _ => "Checks passed".to_owned(),
        },
        DwarfId::Leistungs => match &report.http {
            CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
                if let Measurement::Measured { value, .. } = data.elapsed_ms {
                    format!("HTTP exchange: {value} ms")
                } else {
                    "HTTP checks passed".to_owned()
                }
            }
            _ => "Checks passed".to_owned(),
        },
        _ => "Checks passed".to_owned(),
    };
    ("PASS", detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netzzwergenwacht::domain::{
        AuditTarget, EvidenceSnapshot, HttpEvidence, MeasurementUnit, TargetPolicy,
    };

    fn sample_audit_report() -> analysis::AuditReport {
        let target = AuditTarget::parse("https://example.org/login", TargetPolicy::PublicOnly)
            .expect("valid target");
        let snapshot = EvidenceSnapshot {
            target: target.clone(),
            captured_at_unix_secs: 1_700_000_000,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: target.as_str().to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: Vec::new(),
                    elapsed_ms: Measurement::Measured {
                        value: 15,
                        unit: MeasurementUnit::Milliseconds,
                    },
                    body_bytes: 64,
                    body_truncated: false,
                    body_text: "<!doctype html><html lang=\"en\"><head><title>Login</title></head><body><h1>Login</h1></body></html>".to_owned(),
                },
            },
            tls: CollectorOutcome::default(),
            browser: CollectorOutcome::default(),
            lighthouse: CollectorOutcome::default(),
            axe: CollectorOutcome::default(),
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        analysis::run_all(&snapshot)
    }

    #[test]
    fn render_handoff_json_attaches_unverified_source_correlations_and_rejects_missing_repo() {
        let report = sample_audit_report();
        let err = render_handoff_json(&report, Some(Path::new("/nonexistent/nzw-missing-repo")))
            .expect_err("missing repo root must fail loudly");
        assert!(err.contains("source correlation failed"));

        let temp_dir = std::env::temp_dir().join(format!(
            "nzw-cli-corr-test-{}-{}",
            std::process::id(),
            1_700_000_000u64
        ));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("create temp repo");
        std::fs::write(
            temp_dir.join("nginx.conf"),
            "add_header Content-Security-Policy \"default-src 'self'\";\nadd_header Strict-Transport-Security \"max-age=31536000\";\n",
        )
        .expect("write config");

        let json = render_handoff_json(&report, Some(&temp_dir)).expect("render handoff JSON");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        let items = parsed.as_array().expect("handoff array");
        let correlated = items
            .iter()
            .find(|item| {
                item["source_correlations"]
                    .as_array()
                    .is_some_and(|arr| !arr.is_empty())
            })
            .expect("expected at least one finding correlated to nginx.conf");
        assert_eq!(correlated["source_correlations"][0]["path"], "nginx.conf");
        assert_eq!(
            correlated["source_correlations"][0]["unverified_by_runtime"],
            true
        );
        assert_eq!(correlated["lifecycle_state"], "open");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
