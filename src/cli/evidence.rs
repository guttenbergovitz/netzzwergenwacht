//! `nzw evidence`: offline verification of exported evidence bundles (ADR 0059).

use std::fmt::Write as _;
use std::process::ExitCode;

use netzzwergenwacht::evidence_bundle::{
    self, ConsistencyStatus, ExternalDigestStatus, VerifyLimits, VerifyReport,
};

use netzzwergenwacht::domain::{AuditTarget, CollectorOutcome, TargetPolicy};
use netzzwergenwacht::evidence_store::{
    EvidenceStore, ScreenshotDiffEntry, ScreenshotDiffStatus, ScreenshotMeta, ScreenshotRecord,
    ScreenshotViewportKind,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::args::{
    EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_FINDINGS, EXIT_INSUFFICIENT_EVIDENCE, EXIT_OK,
    EvidenceAction, EvidenceArgs, EvidenceFormat, EvidenceVerifyArgs, ScreenshotAction,
    ScreenshotCaptureArgs, ScreenshotDiffArgs, ScreenshotListArgs,
};
use super::output::stdout_writeln;

pub(crate) async fn evidence_command(args: EvidenceArgs) -> ExitCode {
    match args.action {
        EvidenceAction::Verify(verify_args) => verify_command(&verify_args),
        EvidenceAction::Screenshots(shots) => screenshots_command(shots.action).await,
    }
}

async fn screenshots_command(action: ScreenshotAction) -> ExitCode {
    match action {
        ScreenshotAction::Capture(args) => capture_screenshots_cmd(&args).await,
        ScreenshotAction::List(args) => list_screenshots_cmd(&args).await,
        ScreenshotAction::Diff(args) => diff_screenshots_cmd(&args).await,
    }
}

async fn open_store(evidence_dir: Option<&std::path::Path>) -> Result<EvidenceStore, ExitCode> {
    let db_path = netzzwergenwacht::orchestration::default_evidence_db_path(evidence_dir);
    EvidenceStore::open(&db_path).await.map_err(|err| {
        eprintln!("failed to open evidence store {}: {err}", db_path.display());
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    })
}

async fn capture_screenshots_cmd(args: &ScreenshotCaptureArgs) -> ExitCode {
    let policy = if args.allow_private {
        TargetPolicy::AllowPrivate
    } else {
        TargetPolicy::PublicOnly
    };
    let target = match AuditTarget::parse(&args.url, policy) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("invalid target URL: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    let timeout = Duration::from_secs(args.timeout_secs.clamp(1, 180));
    let (outcome, shots) = netzzwergenwacht::adapters::browser::run_browser_with_screenshots(
        &target,
        timeout,
        policy,
        args.full_page,
    )
    .await;
    let (width, height) = match &outcome {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
            let vp = data.viewports.first();
            (vp.map_or(1280, |v| v.width), vp.map_or(720, |v| v.height))
        }
        _ => (1280, 720),
    };
    let store = match open_store(args.evidence_dir.as_deref()).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let mut saved = Vec::new();
    for (kind, bytes_opt) in [
        (ScreenshotViewportKind::Viewport, shots.viewport_png),
        (ScreenshotViewportKind::FullPage, shots.full_page_png),
    ] {
        let Some(bytes) = bytes_opt else { continue };
        let meta = ScreenshotMeta {
            run_id: &args.run_id,
            url: target.as_str(),
            viewport_kind: kind,
            width,
            height,
            captured_at_unix_secs: now,
        };
        match store.save_screenshot(meta, &bytes).await {
            Ok(sha256) => saved.push(ScreenshotRecord {
                run_id: args.run_id.clone(),
                url: netzzwergenwacht::domain::redacted_url(target.as_str()),
                viewport_kind: kind,
                sha256,
                byte_len: bytes.len(),
                width,
                height,
                captured_at_unix_secs: now,
            }),
            Err(err) => {
                eprintln!("failed to save {} screenshot: {err}", kind.as_str());
                return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
            }
        }
    }
    if saved.is_empty() {
        let state = match &outcome {
            CollectorOutcome::Captured { .. } => "captured",
            CollectorOutcome::Partial { .. } => "partial",
            CollectorOutcome::Unavailable { reason } | CollectorOutcome::Skipped { reason } => {
                reason.as_str()
            }
            CollectorOutcome::Failed { error } => error.as_str(),
        };
        eprintln!("no screenshot bytes captured (browser state: {state})");
        return ExitCode::from(EXIT_INSUFFICIENT_EVIDENCE);
    }
    emit_screenshot_records(&saved, args.format)
}

async fn list_screenshots_cmd(args: &ScreenshotListArgs) -> ExitCode {
    let store = match open_store(args.evidence_dir.as_deref()).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let records = match store.list_run_screenshots(&args.run_id, 256).await {
        Ok(r) => r,
        Err(err) => {
            eprintln!("failed to list screenshots: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    emit_screenshot_records(&records, args.format)
}

async fn diff_screenshots_cmd(args: &ScreenshotDiffArgs) -> ExitCode {
    let store = match open_store(args.evidence_dir.as_deref()).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let entries = match store
        .compare_run_screenshots(&args.baseline_run_id, &args.current_run_id, 256)
        .await
    {
        Ok(e) => e,
        Err(err) => {
            eprintln!("failed to compare screenshots: {err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    emit_screenshot_diffs(&entries, args.format)
}

fn emit_screenshot_records(records: &[ScreenshotRecord], format: EvidenceFormat) -> ExitCode {
    match format {
        EvidenceFormat::Json => match serde_json::to_string_pretty(records) {
            Ok(json) => {
                let _ = stdout_writeln(&json);
                ExitCode::from(EXIT_OK)
            }
            Err(err) => {
                eprintln!("failed to serialise screenshots JSON: {err}");
                ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
            }
        },
        EvidenceFormat::Text => {
            if records.is_empty() {
                let _ = stdout_writeln("No screenshots recorded for this run.");
                return ExitCode::from(EXIT_OK);
            }
            for r in records {
                let _ = stdout_writeln(&format!(
                    "{} [{}] {} bytes sha256={}",
                    r.url,
                    r.viewport_kind.as_str(),
                    r.byte_len,
                    r.sha256
                ));
            }
            ExitCode::from(EXIT_OK)
        }
    }
}

fn emit_screenshot_diffs(entries: &[ScreenshotDiffEntry], format: EvidenceFormat) -> ExitCode {
    match format {
        EvidenceFormat::Json => match serde_json::to_string_pretty(entries) {
            Ok(json) => {
                let _ = stdout_writeln(&json);
                ExitCode::from(EXIT_OK)
            }
            Err(err) => {
                eprintln!("failed to serialise screenshot diff JSON: {err}");
                ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
            }
        },
        EvidenceFormat::Text => {
            if entries.is_empty() {
                let _ = stdout_writeln("No screenshots recorded in either run.");
                return ExitCode::from(EXIT_OK);
            }
            for e in entries {
                let detail = match &e.status {
                    ScreenshotDiffStatus::Unchanged { sha256 } => {
                        format!("unchanged sha256={sha256}")
                    }
                    ScreenshotDiffStatus::Changed {
                        byte_delta,
                        pixel_diff,
                        ..
                    } => {
                        if let Some(px) = pixel_diff {
                            let pct_whole = px.changed_ratio_bps / 100;
                            let pct_frac = px.changed_ratio_bps % 100;
                            let dims = if px.dimensions_changed {
                                format!(
                                    " dims={}x{}->{}x{}",
                                    px.baseline_width,
                                    px.baseline_height,
                                    px.current_width,
                                    px.current_height
                                )
                            } else {
                                String::new()
                            };
                            let bbox = px.changed_bbox.map_or_else(String::new, |[x, y, w, h]| {
                                format!(" bbox={x},{y},{w},{h}")
                            });
                            format!(
                                "changed {pct_whole}.{pct_frac:02}% pixels ({}/{}){dims}{bbox} byte_delta={byte_delta:+}",
                                px.changed_pixels, px.compared_pixels
                            )
                        } else {
                            format!("changed byte_delta={byte_delta:+} pixel_diff=unavailable")
                        }
                    }
                    ScreenshotDiffStatus::Added { current_sha256 } => {
                        format!("added sha256={current_sha256}")
                    }
                    ScreenshotDiffStatus::MissingInCurrent { baseline_sha256 } => {
                        format!("missing_in_current baseline_sha256={baseline_sha256}")
                    }
                };
                let _ = stdout_writeln(&format!(
                    "{} [{}] {detail}",
                    e.url,
                    e.viewport_kind.as_str()
                ));
            }
            ExitCode::from(EXIT_OK)
        }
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
