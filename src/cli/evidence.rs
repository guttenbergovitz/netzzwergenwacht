//! `nzw evidence`: offline verification of exported evidence bundles (ADR 0059).

use std::fmt::Write as _;
use std::process::ExitCode;

use netzzwergenwacht::evidence_bundle::{
    self, ConsistencyStatus, ExternalDigestStatus, VerifyLimits, VerifyReport,
};

use super::args::{
    EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_FINDINGS, EXIT_INSUFFICIENT_EVIDENCE, EXIT_OK,
    EvidenceAction, EvidenceArgs, EvidenceFormat, EvidenceVerifyArgs,
};
use super::output::stdout_writeln;

pub(crate) fn evidence_command(args: EvidenceArgs) -> ExitCode {
    match args.action {
        EvidenceAction::Verify(verify_args) => verify_command(&verify_args),
    }
}

fn verify_command(args: &EvidenceVerifyArgs) -> ExitCode {
    let report = match evidence_bundle::verify_bundle(
        &args.bundle,
        args.sha256.as_deref(),
        &VerifyLimits::default(),
    ) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };

    let output = match args.format {
        EvidenceFormat::Text => render_text(&report),
        EvidenceFormat::Json => match serde_json::to_string_pretty(&report) {
            Ok(json) => json,
            Err(err) => {
                eprintln!("failed to serialise verification report: {err}");
                return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
            }
        },
    };
    let _ = stdout_writeln(output.trim_end());
    ExitCode::from(exit_code(&report, args.require_external_digest))
}

const fn exit_code(report: &VerifyReport, require_external_digest: bool) -> u8 {
    match (report.internal_consistency, report.external_digest) {
        (ConsistencyStatus::Pass, ExternalDigestStatus::Matched) => EXIT_OK,
        (ConsistencyStatus::Pass, ExternalDigestStatus::Absent) => {
            if require_external_digest {
                EXIT_INSUFFICIENT_EVIDENCE
            } else {
                EXIT_OK
            }
        }
        (ConsistencyStatus::Fail, _) | (_, ExternalDigestStatus::Mismatched) => EXIT_FINDINGS,
    }
}

fn render_text(report: &VerifyReport) -> String {
    let consistency = match report.internal_consistency {
        ConsistencyStatus::Pass => "pass",
        ConsistencyStatus::Fail => "fail",
    };
    let digest = match report.external_digest {
        ExternalDigestStatus::Matched => "matched",
        ExternalDigestStatus::Mismatched => "mismatched",
        ExternalDigestStatus::Absent => "absent",
    };

    let mut out = String::new();
    let _ = writeln!(out, "Internal consistency: {consistency}");
    let _ = writeln!(out, "External digest: {digest}");
    if report.external_digest == ExternalDigestStatus::Absent {
        let _ = writeln!(
            out,
            "Notice: internal consistency only; no independent digest supplied"
        );
    }
    if let Some(sha) = &report.bundle_sha256 {
        let _ = writeln!(out, "Bundle SHA-256: {sha}");
    }
    if let Some(expected) = &report.expected_sha256 {
        let _ = writeln!(out, "Expected SHA-256: {expected}");
    }
    if let Some(version) = report.format_version {
        let _ = writeln!(out, "Format version: {version}");
    }
    if let Some(run_id) = &report.run_id {
        let _ = writeln!(out, "Run ID: {run_id}");
    }
    if let Some(snapshot_id) = &report.snapshot_id {
        let _ = writeln!(out, "Snapshot ID: {snapshot_id}");
    }
    let _ = writeln!(out, "Entries: {}", report.entry_count);
    let _ = writeln!(out, "Index links: {}", report.link_count);

    if !report.issues.is_empty() {
        let _ = writeln!(out, "Issues ({}):", report.issues.len());
        for issue in &report.issues {
            if let Some(path) = &issue.path {
                let _ = writeln!(out, "  - {path}: {}", issue.reason);
            } else {
                let _ = writeln!(out, "  - {}", issue.reason);
            }
        }
    }
    out
}
