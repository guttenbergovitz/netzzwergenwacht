//! Quality domains and the verdict vocabulary shown for them.
//!
//! These types are the engine's answer to "how did this domain fare", and every interface shows
//! them as they are. They live in `nzw-contracts` so an interface that cannot link the engine
//! (a browser build) can still name and render them.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Quality dimensions evaluated by `NetzZwergenWacht` (Phase II §8).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum QualityDomain {
    /// Functional behaviour and user-facing interaction integrity.
    FunctionalIntegrity,
    /// Browser runtime stability, console/exception health, and resource loading.
    RuntimeStability,
    /// Laboratory and runtime performance characteristics.
    Performance,
    /// Automated accessibility checks (never proof of legal WCAG compliance).
    Accessibility,
    /// Layout geometry, responsive behaviour, and visual integrity.
    VisualQuality,
    /// External surface security, TLS, headers, cookies, and CSP.
    SurfaceSecurity,
    /// Consent behaviour, third-party tracking, and browser storage hygiene.
    Privacy,
    /// Content quality, localisation, media integrity, and link health.
    ContentIntegrity,
    /// Indexability, metadata, structured data, and semantic discoverability.
    Discoverability,
    /// Network availability, transport reliability, and dependency resilience.
    Reliability,
    /// Completeness and integrity of collected diagnostic evidence.
    EvidenceCoverage,
}

impl QualityDomain {
    /// All eleven Phase II quality domains in canonical display order.
    pub const ALL: [Self; 11] = [
        Self::FunctionalIntegrity,
        Self::RuntimeStability,
        Self::Performance,
        Self::Accessibility,
        Self::VisualQuality,
        Self::SurfaceSecurity,
        Self::Privacy,
        Self::ContentIntegrity,
        Self::Discoverability,
        Self::Reliability,
        Self::EvidenceCoverage,
    ];

    /// Concise human-readable label for reports and TUI panels.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::FunctionalIntegrity => "Functional Integrity",
            Self::RuntimeStability => "Runtime Stability",
            Self::Performance => "Performance",
            Self::Accessibility => "Accessibility",
            Self::VisualQuality => "Visual Quality",
            Self::SurfaceSecurity => "Surface Security",
            Self::Privacy => "Privacy",
            Self::ContentIntegrity => "Content Integrity",
            Self::Discoverability => "Discoverability",
            Self::Reliability => "Reliability",
            Self::EvidenceCoverage => "Evidence Coverage",
        }
    }
}

/// Explicit verdict for a single [`QualityDomain`] or overall assessment.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DomainVerdict {
    /// No blocking defects observed and required evidence was captured.
    Pass,
    /// One or more blocking defects (`Critical` or `High`) were observed.
    Fail,
    /// Required evidence was missing, failed, skipped, or inconclusive.
    InsufficientEvidence,
    /// Domain is not applicable to the target or configured profile.
    NotApplicable,
    /// Observed defects were explicitly waived under a documented exception.
    Waived,
    /// The domain has rules, but none of them was evaluated: every check was skipped or
    /// unavailable, or none ran. No collector failed, so this is a gap in coverage, not a fault.
    NotEvaluated,
    /// Evidence acquisition for the domain failed, so nothing was established about it. This is
    /// a fault in the audit, which says nothing about the target.
    ExecutionError,
}

impl DomainVerdict {
    /// Whether the verdict says the evidence needed to judge the domain is missing, for
    /// whatever reason, so a pass cannot be asserted.
    #[must_use]
    pub const fn lacks_evidence(self) -> bool {
        matches!(
            self,
            Self::InsufficientEvidence | Self::NotEvaluated | Self::ExecutionError
        )
    }

    /// The words an interface shows for the verdict.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "Passed",
            Self::Fail => "Failed",
            Self::InsufficientEvidence => "Insufficient evidence",
            Self::NotEvaluated => "Not evaluated",
            Self::ExecutionError => "Execution error",
            Self::NotApplicable => "Not applicable",
            Self::Waived => "Waived",
        }
    }

    /// Short uppercase badge suitable for tables and terminal summaries.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::InsufficientEvidence => "INSUFF",
            Self::NotApplicable => "N/A",
            Self::Waived => "WAIVED",
            Self::NotEvaluated => "N/EVAL",
            Self::ExecutionError => "ERROR",
        }
    }
}

/// Folds domain verdicts into one aggregate that never hides a failure.
///
/// A confirmed defect (`Fail`) outranks everything. An audit fault (`ExecutionError`) outranks a
/// gap in coverage, and any gap (or an incomplete primary collection, `incomplete_collection`)
/// outranks `Pass`. `NotApplicable` and `Waived` do not affect the aggregate.
#[must_use]
pub fn aggregate_verdict(
    verdicts: impl IntoIterator<Item = DomainVerdict>,
    incomplete_collection: bool,
) -> DomainVerdict {
    let mut any_fail = false;
    let mut any_error = false;
    let mut any_gap = incomplete_collection;
    for verdict in verdicts {
        match verdict {
            DomainVerdict::Fail => any_fail = true,
            DomainVerdict::ExecutionError => any_error = true,
            DomainVerdict::InsufficientEvidence | DomainVerdict::NotEvaluated => any_gap = true,
            DomainVerdict::Pass | DomainVerdict::NotApplicable | DomainVerdict::Waived => {}
        }
    }
    if any_fail {
        DomainVerdict::Fail
    } else if any_error {
        DomainVerdict::ExecutionError
    } else if any_gap {
        DomainVerdict::InsufficientEvidence
    } else {
        DomainVerdict::Pass
    }
}

/// Canonical release acceptance verdict distinct from raw finding counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceOutcome {
    /// All acceptance requirements and coverage gates satisfied.
    #[default]
    Pass,
    /// Confirmed policy violations (unwaived findings or failed required gates).
    Fail,
    /// Required discovery, collector, or rule coverage was not established.
    InsufficientEvidence,
    /// Execution, transport, or persistence failure prevented an authoritative audit.
    Error,
}

impl AcceptanceOutcome {
    /// The words an interface shows for the outcome.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "Passed",
            Self::Fail => "Failed",
            Self::InsufficientEvidence => "Insufficient evidence",
            Self::Error => "Execution error",
        }
    }
}
