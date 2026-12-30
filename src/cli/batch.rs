//! `nzw batch`: audits for a list of targets.

use netzzwergenwacht::analysis::{self, AuditReport};
use netzzwergenwacht::collection;
use netzzwergenwacht::config::{self, PolicyEvaluation};
use netzzwergenwacht::domain::{AuditTarget, CollectorOutcome, TargetPolicy};
use netzzwergenwacht::persistence::{self};
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use super::args::{
    BatchArgs, EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_FINDINGS, EXIT_INSUFFICIENT_EVIDENCE, EXIT_OK,
};
use super::check::{load_optional_config, merge_policy};
use super::output::render_batch_report;

#[derive(Debug, Serialize)]
pub(crate) struct TargetErrorEntry {
    pub(crate) raw_target: String,
    pub(crate) error: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct BatchItem {
    pub(crate) report: AuditReport,
    pub(crate) policy: PolicyEvaluation,
}

#[derive(Debug, Serialize)]
pub(crate) struct BatchReport {
    pub(crate) total_targets: usize,
    pub(crate) completed: usize,
    pub(crate) failed_targets: usize,
    pub(crate) target_errors: Vec<TargetErrorEntry>,
    pub(crate) items: Vec<BatchItem>,
}

pub(crate) async fn run_batch(args: &BatchArgs) -> ExitCode {
    let targets_file = args.targets_file.as_path();
    let config_path = args.config.as_deref();
    let output = args.output.as_deref();
    let history = args.history.as_deref();
    let (format, allow_private, max_concurrency, fail_on) = (
        args.format,
        args.allow_private,
        args.max_concurrency,
        args.fail_on,
    );
    let app_cfg = match load_optional_config(config_path) {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };
    let policy_cfg = merge_policy(&app_cfg.policy, allow_private, fail_on);
    let target_pol = if policy_cfg.allow_private {
        TargetPolicy::AllowPrivate
    } else {
        TargetPolicy::PublicOnly
    };
    let mut budget = app_cfg.execution_budget();
    if let Some(conc) = max_concurrency {
        budget.max_concurrency = conc.clamp(
            1,
            netzzwergenwacht::domain::ExecutionBudget::MAX_CONCURRENCY,
        );
    }

    let (total_targets, valid_targets, target_errors) =
        match parse_targets_file(targets_file, target_pol) {
            Ok(parsed) => parsed,
            Err(code) => return code,
        };
    if total_targets == 0 {
        eprintln!(
            "targets file {} contains no target URLs",
            targets_file.display()
        );
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    }

    let snapshots = collection::collect_batch(valid_targets, &budget, target_pol).await;
    let mut items = Vec::with_capacity(snapshots.len());
    let mut any_collection_failed = !target_errors.is_empty();
    let mut any_policy_failed = false;
    let mut any_insufficient = false;

    for snap in &snapshots {
        let report = analysis::run_all(snap);
        if let Some(history_path) = history
            && let Err(err) = persistence::append_report(history_path, &report)
        {
            eprintln!(
                "failed to append audit history to {}: {err}",
                history_path.display()
            );
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
        if matches!(report.http, CollectorOutcome::Failed { .. }) {
            any_collection_failed = true;
        }
        let policy = config::evaluate_policy(&report, &policy_cfg);
        match policy.outcome {
            config::AcceptanceOutcome::Error => any_collection_failed = true,
            config::AcceptanceOutcome::Fail => any_policy_failed = true,
            config::AcceptanceOutcome::InsufficientEvidence => any_insufficient = true,
            config::AcceptanceOutcome::Pass => {}
        }
        items.push(BatchItem { report, policy });
    }

    let batch_report = BatchReport {
        total_targets,
        completed: items.len(),
        failed_targets: target_errors.len(),
        target_errors,
        items,
    };

    let code = if any_collection_failed {
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    } else if any_policy_failed {
        ExitCode::from(EXIT_FINDINGS)
    } else if any_insufficient {
        ExitCode::from(EXIT_INSUFFICIENT_EVIDENCE)
    } else {
        ExitCode::from(EXIT_OK)
    };

    render_batch_report(&batch_report, format, output, code)
}

pub(crate) fn parse_targets_file(
    targets_file: &Path,
    target_pol: TargetPolicy,
) -> Result<(usize, Vec<AuditTarget>, Vec<TargetErrorEntry>), ExitCode> {
    let raw_lines = fs::read_to_string(targets_file).map_err(|err| {
        eprintln!(
            "failed to read targets file {}: {err}",
            targets_file.display()
        );
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    })?;

    let mut valid_targets = Vec::new();
    let mut target_errors = Vec::new();
    let mut total_targets = 0usize;

    for line in raw_lines.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        total_targets += 1;
        match AuditTarget::parse(trimmed, target_pol) {
            Ok(t) => valid_targets.push(t),
            Err(err) => target_errors.push(TargetErrorEntry {
                raw_target: trimmed.to_owned(),
                error: err.to_string(),
            }),
        }
    }

    Ok((total_targets, valid_targets, target_errors))
}

pub(crate) async fn batch_command(args: BatchArgs) -> ExitCode {
    run_batch(&args).await
}
