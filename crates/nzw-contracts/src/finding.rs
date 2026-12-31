//! Vocabulary every interface uses to describe a finding.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Finding severity levels.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational observation with no immediate risk.
    Info,
    /// Low-priority improvement opportunity.
    Low,
    /// Moderate issue affecting quality or posture.
    Medium,
    /// High-priority defect requiring prompt remediation.
    High,
    /// Critical reliability or security failure.
    Critical,
}

impl Severity {
    /// The words an interface shows for the severity.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
            Self::Info => "Info",
        }
    }
}

/// Confidence in a finding.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Indirect or heuristic signal.
    Low,
    /// Reliable signal with minor ambiguity.
    Medium,
    /// Direct, unambiguous evidence.
    High,
}

impl Confidence {
    /// The words an interface shows for the confidence.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        }
    }
}

/// Persisted remediation lifecycle state of a finding across audits and verifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingLifecycleStatus {
    /// Observed in an audit and not yet resolved or verified.
    Open,
    /// Acknowledged by an operator or agent working on a fix.
    Claimed,
    /// Reported as fixed and awaiting independent re-verification.
    FixedPendingVerification,
    /// Confirmed absent by an independent re-verification with sufficient evidence.
    Verified,
    /// Verification could not establish whether the issue is resolved.
    Unverified,
    /// Returned after having previously been verified as resolved.
    Regressed,
    /// Explicitly accepted as a documented risk exception.
    Waived,
}

impl FindingLifecycleStatus {
    /// Plain-language status label shared by desktop, terminal and exported views.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Claimed => "Claimed",
            Self::FixedPendingVerification => "Pending verification",
            Self::Verified => "Verified",
            Self::Unverified => "Unverified",
            Self::Regressed => "Regressed",
            Self::Waived => "Waived",
        }
    }

    /// Compact ASCII badge label so colour is never the only signal.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Claimed => "claimed",
            Self::FixedPendingVerification => "pending",
            Self::Verified => "verified",
            Self::Unverified => "unverified",
            Self::Regressed => "regressed",
            Self::Waived => "waived",
        }
    }
}
