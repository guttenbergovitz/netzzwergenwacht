//! Retention of live workbench runs in the evidence store.
//!
//! The workbench retains a finished check, investigation or patrol the same way `nzw check`,
//! `nzw investigate` and `nzw patrol` do, so a history read from the evidence store shows runs
//! from every interface. A failed write never hides the run: the report carries the reason in
//! `store_error` and the operator is told through a warning event and a partial completion.

use std::path::{Path, PathBuf};
use tokio::time::Instant;

use crate::analysis::AuditReport;
use crate::analysis::assessment::assess_audit_report;
use crate::events::{DiagnosticEventPayload, DiagnosticEventSink, EventContext};
use crate::evidence_store::RunVerdicts;
use crate::investigation::InvestigationReport;
use crate::orchestration::{
    PersistError, default_evidence_db_path, persist_audit_run, persist_investigation_run,
    persist_patrol_run,
};
use crate::patrol::PatrolReport;

use super::TuiError;

/// Identifies one workbench run by wall-clock instant, so concurrent runs cannot collide.
pub(super) fn unique_run_id(prefix: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{prefix}-{}-{:09}", now.as_secs(), now.subsec_nanos())
}

/// Records a deterministic check. The assessment is stored with it; no acceptance policy is
/// evaluated in the workbench, so none is recorded.
pub(super) async fn retain_check(
    evidence_dir: &Path,
    report: &mut AuditReport,
    deadline: Instant,
    sink: &DiagnosticEventSink,
) -> Result<(), TuiError> {
    let path = default_evidence_db_path(Some(evidence_dir));
    let assessment = assess_audit_report(report);
    let stored = persist_audit_run(
        &path,
        &unique_run_id("tui-check"),
        report,
        Some(RunVerdicts {
            assessment: &assessment,
            acceptance: None,
        }),
        deadline,
    )
    .await;
    stored.map_err(|source| {
        report.store_error = Some(source.to_string());
        not_stored(path, source, report.target.as_str(), sink)
    })
}

/// Records an investigation's initial audit.
pub(super) async fn retain_investigation(
    evidence_dir: &Path,
    report: &mut InvestigationReport,
    deadline: Instant,
    sink: &DiagnosticEventSink,
) -> Result<(), TuiError> {
    let path = default_evidence_db_path(Some(evidence_dir));
    let stored = persist_investigation_run(&path, report, deadline).await;
    stored.map_err(|source| {
        report.store_error = Some(source.to_string());
        not_stored(path, source, report.target.as_str(), sink)
    })
}

/// Records a patrol's initial audit, or its application graph findings.
pub(super) async fn retain_patrol(
    evidence_dir: &Path,
    report: &mut PatrolReport,
    deadline: Instant,
    sink: &DiagnosticEventSink,
) -> Result<(), TuiError> {
    let path = default_evidence_db_path(Some(evidence_dir));
    let stored = persist_patrol_run(&path, report, deadline).await;
    stored.map_err(|source| {
        report.store_error = Some(source.to_string());
        not_stored(path, source, report.target.as_str(), sink)
    })
}

/// Builds the error for a run that was not retained and tells the operator at once.
fn not_stored(
    path: PathBuf,
    source: PersistError,
    target: &str,
    sink: &DiagnosticEventSink,
) -> TuiError {
    let error = TuiError::EvidenceNotStored { path, source };
    sink.emit(
        EventContext::new().with_target(target),
        DiagnosticEventPayload::Warning {
            message: error.to_string(),
        },
    );
    error
}
