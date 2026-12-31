//! `nzw report` and `nzw diff`: offline reading and comparison of saved reports.

use netzzwergenwacht::config::{self, PolicyConfig};
use netzzwergenwacht::domain::CollectorOutcome;
use netzzwergenwacht::persistence::{self};
use std::path::Path;
use std::process::ExitCode;

use super::args::{
    AudienceArg, DiffArgs, EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_FINDINGS,
    EXIT_INSUFFICIENT_EVIDENCE, EXIT_OK, OutputFormat, ReportArgs,
};
use super::output::{
    emit_handoff_output, print_diff_report, print_investigation_text, print_text_report,
    render_audit_ci_or_llm, render_stored_patrol, write_output_or_stdout,
};

pub(crate) fn run_report_cmd(
    file: &Path,
    format: OutputFormat,
    output: Option<&Path>,
    audience: AudienceArg,
    source_repo: Option<&Path>,
) -> ExitCode {
    let raw = match std::fs::read_to_string(file) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to read {}: {err}", file.display());
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    let role: netzzwergenwacht::investigation::RolePerspective = audience.into();

    if let Ok(patrol) = serde_json::from_str::<netzzwergenwacht::patrol::PatrolReport>(&raw) {
        return render_stored_patrol(&patrol, &raw, format, role);
    }

    if let Ok(inv) =
        serde_json::from_str::<netzzwergenwacht::investigation::InvestigationReport>(&raw)
    {
        match format {
            OutputFormat::Json => {
                let _ = super::output::stdout_writeln(&raw);
            }
            OutputFormat::Markdown | OutputFormat::Llm => {
                let _ = super::output::stdout_writeln(
                    &netzzwergenwacht::investigation::reporting::render_markdown_report(&inv),
                );
            }
            OutputFormat::Text => print_investigation_text(&inv, false),
            OutputFormat::Html => {
                let md = netzzwergenwacht::investigation::reporting::render_markdown_report(&inv);
                let _ = super::output::stdout_writeln(
                    &netzzwergenwacht::report_html::wrap_preformatted_html(
                        "Investigation Report",
                        &md,
                    ),
                );
            }
            OutputFormat::Sarif
            | OutputFormat::Junit
            | OutputFormat::Github
            | OutputFormat::Sitemap
            | OutputFormat::Llms
            | OutputFormat::Handoff => {
                eprintln!(
                    "format `{format:?}` is not supported for investigation reports in `nzw report` (use json, markdown, llm or html)"
                );
                return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
            }
        }
        return ExitCode::from(EXIT_OK);
    }

    match persistence::load_latest_or_single(file) {
        Ok(audit) => render_stored_audit(&audit, format, output, source_repo),
        Err(err) => {
            eprintln!(
                "failed to parse {} as Patrol, Investigation, or Audit report: {err}",
                file.display()
            );
            ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
        }
    }
}

pub(crate) fn run_diff(
    baseline_path: &Path,
    current_path: &Path,
    format: OutputFormat,
    output: Option<&Path>,
) -> ExitCode {
    let baseline = match persistence::load_latest_or_single(baseline_path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("failed to load baseline {}: {err}", baseline_path.display());
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    let current = match persistence::load_latest_or_single(current_path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("failed to load current {}: {err}", current_path.display());
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };

    let diff = persistence::diff_reports(&baseline, &current);
    // "No new findings" is only a pass when two complete audits of one target were compared
    // and no deltas were left unverified.
    let not_compared = diff.not_comparable_reason.as_deref().or(
        if !matches!(
            baseline.http,
            CollectorOutcome::Captured { .. } | CollectorOutcome::Partial { .. }
        ) {
            Some("the baseline audit did not collect the target")
        } else if !matches!(
            current.http,
            CollectorOutcome::Captured { .. } | CollectorOutcome::Partial { .. }
        ) {
            Some("the current audit did not collect the target")
        } else if baseline.cancelled {
            Some("the baseline audit was cancelled and is partial")
        } else if current.cancelled {
            Some("the current audit was cancelled and is partial")
        } else {
            None
        },
    );
    let code = if let Some(reason) = not_compared {
        eprintln!("not compared: {reason}");
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    } else if diff.summary.new_count > 0 {
        ExitCode::from(EXIT_FINDINGS)
    } else if diff.summary.unverified_count > 0 {
        ExitCode::from(EXIT_INSUFFICIENT_EVIDENCE)
    } else {
        ExitCode::from(EXIT_OK)
    };

    match format {
        OutputFormat::Json => match serde_json::to_string_pretty(&diff) {
            Ok(json) => {
                let _ = super::output::stdout_writeln(&json);
                code
            }
            Err(err) => {
                eprintln!("failed to serialise diff JSON: {err}");
                ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
            }
        },
        OutputFormat::Text | OutputFormat::Markdown | OutputFormat::Llm => {
            print_diff_report(&diff);
            code
        }
        OutputFormat::Html => {
            let html = netzzwergenwacht::report_html::render_diff_html(&diff);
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
            let sarif = netzzwergenwacht::report_sarif::render_diff_sarif(&diff);
            match write_output_or_stdout(output, &sarif) {
                Ok(()) => code,
                Err(err_code) => err_code,
            }
        }
    }
}

pub(crate) fn diff_command(args: DiffArgs) -> ExitCode {
    let DiffArgs {
        baseline,
        current,
        format,
        output,
    } = args;
    run_diff(&baseline, &current, format, output.as_deref())
}

pub(crate) fn report_command(args: ReportArgs) -> ExitCode {
    let ReportArgs {
        file,
        format,
        output,
        audience,
        source_repo,
    } = args;
    run_report_cmd(
        &file,
        format,
        output.as_deref(),
        audience,
        source_repo.as_deref(),
    )
}

fn render_stored_audit(
    audit: &netzzwergenwacht::analysis::AuditReport,
    format: OutputFormat,
    output: Option<&Path>,
    source_repo: Option<&Path>,
) -> ExitCode {
    if format != OutputFormat::Handoff && source_repo.is_some() {
        eprintln!("warning: --source-repo is only applied with --format handoff; ignoring");
    }
    let eval = config::evaluate_policy(audit, &PolicyConfig::default());
    match format {
        OutputFormat::Json => {
            if let Ok(json) = serde_json::to_string_pretty(audit) {
                let _ = super::output::stdout_writeln(&json);
            }
        }
        OutputFormat::Text | OutputFormat::Markdown | OutputFormat::Llm => {
            let assessment = netzzwergenwacht::analysis::assessment::assess_audit_report(audit);
            print_text_report(audit, &eval, &assessment);
        }
        OutputFormat::Html => {
            let assessment = netzzwergenwacht::analysis::assessment::assess_audit_report(audit);
            let html = netzzwergenwacht::report_html::render_audit_html(audit, &assessment);
            if let Err(code) = write_output_or_stdout(output, &html) {
                return code;
            }
        }
        OutputFormat::Sarif => {
            let sarif = netzzwergenwacht::report_sarif::render_audit_sarif(audit);
            if let Err(code) = write_output_or_stdout(output, &sarif) {
                return code;
            }
        }
        OutputFormat::Handoff => {
            return emit_handoff_output(audit, source_repo, output, ExitCode::from(EXIT_OK));
        }
        OutputFormat::Junit | OutputFormat::Github | OutputFormat::Sitemap | OutputFormat::Llms => {
            let rendered = render_audit_ci_or_llm(audit, format);
            if let Err(code) = write_output_or_stdout(output, &rendered) {
                return code;
            }
        }
    }
    ExitCode::from(EXIT_OK)
}
