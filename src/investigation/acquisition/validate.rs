//! Pure pre-execution policy, scope, path and instrument validation (ADR 0055 rule 3).

use std::collections::BTreeSet;

use crate::domain::{AuditTarget, InvestigationScope, TargetPolicy};

use super::types::{AcquisitionRequest, RejectionReason};

/// Context supplied by orchestrator code for pure request validation.
#[derive(Debug, Clone)]
pub struct ValidationContext {
    /// Network SSRF target policy.
    pub policy: TargetPolicy,
    /// Authorised mission origin scope.
    pub scope: InvestigationScope,
    /// Allowed URL path prefixes (`/` allows all paths on permitted origins).
    pub allowed_path_prefixes: Vec<String>,
    /// Instruments confirmed installed on this host.
    pub available_instruments: BTreeSet<String>,
    /// Whether a retained `EvidenceSnapshot` exists for offline queries.
    pub snapshot_present: bool,
    /// Whether a baseline report is loaded by the orchestrator for run comparison.
    pub baseline_report_present: bool,
}

/// Typed pre-execution validation failure (intent moves to `Rejected`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationRejection {
    /// Typed rejection reason code.
    pub code: RejectionReason,
    /// Human-readable reason detail (never contains secrets).
    pub detail: String,
}

impl ValidationRejection {
    fn new(code: RejectionReason, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

/// Checks a request against policy, scope, paths, instruments and prerequisites.
///
/// Pure and synchronous: performs zero network I/O and mutates nothing.
///
/// # Errors
///
/// Returns [`ValidationRejection`] with a typed `RejectionReason` code when policy,
/// origin scope, path prefixes, required instruments or prerequisites fail.
pub fn validate_request(
    req: &AcquisitionRequest,
    ctx: &ValidationContext,
) -> Result<(), ValidationRejection> {
    match req {
        AcquisitionRequest::FetchHttpObservation { url } => {
            let _ = checked_target(url.as_str(), ctx)?;
            Ok(())
        }
        AcquisitionRequest::RenderPageWithBrowser {
            url,
            with_axe,
            with_lighthouse,
        } => {
            let _ = checked_target(url.as_str(), ctx)?;
            require_instrument(&ctx.available_instruments, "chromium")?;
            if *with_axe {
                require_instrument(&ctx.available_instruments, "axe")?;
            }
            if *with_lighthouse {
                require_instrument(&ctx.available_instruments, "lighthouse")?;
            }
            Ok(())
        }
        AcquisitionRequest::RunDiagnosticQuery { .. } => {
            if ctx.snapshot_present {
                Ok(())
            } else {
                Err(ValidationRejection::new(
                    RejectionReason::BaselineUnavailable,
                    "retained snapshot is not available for offline query",
                ))
            }
        }
        AcquisitionRequest::RequestL3Approval { spec, .. } => spec
            .canonicalised()
            .map(|_| ())
            .map_err(|e| ValidationRejection::new(RejectionReason::InvalidRequest, e.to_string())),
        AcquisitionRequest::CompareWithRetainedRun {
            baseline_run_id,
            max_pages,
        } => {
            if !is_safe_run_ref(baseline_run_id) {
                return Err(ValidationRejection::new(
                    RejectionReason::InvalidBaselineRef,
                    "baseline_run_id must be 1..=128 ASCII letters, digits, `-` or `_`",
                ));
            }
            if max_pages.is_some_and(|n| n == 0) {
                return Err(ValidationRejection::new(
                    RejectionReason::InvalidRequest,
                    "max_pages must be positive when provided",
                ));
            }
            if ctx.baseline_report_present {
                Ok(())
            } else {
                Err(ValidationRejection::new(
                    RejectionReason::BaselineUnavailable,
                    "no orchestrator baseline report available for comparison",
                ))
            }
        }
    }
}

fn checked_target(url: &str, ctx: &ValidationContext) -> Result<AuditTarget, ValidationRejection> {
    let parsed = AuditTarget::parse(url, ctx.policy).map_err(|err| {
        ValidationRejection::new(
            RejectionReason::TargetPolicy,
            format!("URL refused by TargetPolicy: {err}"),
        )
    })?;
    if !ctx.scope.permits_target(&parsed) {
        return Err(ValidationRejection::new(
            RejectionReason::OutsideScope,
            "URL origin is outside the authorised mission scope",
        ));
    }
    if !ctx.allowed_path_prefixes.is_empty() {
        let path = url::Url::parse(url).map_or_else(|_| "/".to_owned(), |u| u.path().to_owned());
        let prefix_ok = ctx
            .allowed_path_prefixes
            .iter()
            .any(|prefix| path.starts_with(prefix.as_str()));
        if !prefix_ok {
            return Err(ValidationRejection::new(
                RejectionReason::PathOutsideScope,
                format!(
                    "URL path is outside allowed path prefixes: {}",
                    ctx.allowed_path_prefixes.join(", ")
                ),
            ));
        }
    }
    Ok(parsed)
}

fn require_instrument(installed: &BTreeSet<String>, name: &str) -> Result<(), ValidationRejection> {
    if installed.contains(name) {
        Ok(())
    } else {
        Err(ValidationRejection::new(
            RejectionReason::InstrumentUnavailable,
            format!("instrument `{name}` is not installed or available on PATH"),
        ))
    }
}

fn is_safe_run_ref(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
