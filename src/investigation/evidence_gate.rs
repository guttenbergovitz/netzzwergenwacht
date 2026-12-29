//! Deterministic hypothesis evidence gate (ADR 0053).
//!
//! Pure validation ensuring a model-proposed [`HypothesisStatus::Supported`] or
//! [`HypothesisStatus::Rejected`] verdict is logically carried by resolved,
//! captured evidence roles. Deterministic findings and model-free verification
//! are never modified here.

use serde::{Deserialize, Serialize};

use super::model::HypothesisStatus;
use crate::domain::{CollectorOutcome, EvidenceSnapshot};

/// Evidence role requirement declared for a hypothesis evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceRequirement {
    /// At least one valid reference resolves to a captured observation.
    #[default]
    ObservationPresence,
    /// Requires both a control/baseline reference and a differing proof reference.
    BaselineContrast,
    /// Requires supporting evidence plus a passing positive/negative control.
    NegativeControl,
}

/// Machine-readable outcome code emitted by [`evaluate_evidence_gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateReason {
    /// Proposed verdict satisfied its evidence requirements.
    Accepted,
    /// Follow-up tool failed or returned no usable output.
    ToolFailed,
    /// Model proposed `Supported` without any resolved evidence citation.
    NoEvidenceCited,
    /// Required collector outcome was `Skipped`, `Unavailable` or `Failed`.
    CollectorUnavailableOrFailed,
    /// `BaselineContrast` lacked a control/baseline observation.
    MissingBaselineControl,
    /// `BaselineContrast` lacked a proof observation.
    MissingProofObservation,
    /// `BaselineContrast` cited identical baseline and proof observations.
    IdenticalBaselineAndProof,
    /// `NegativeControl` lacked a required control observation.
    MissingNegativeControl,
    /// `NegativeControl` recorded a failed or expired control observation.
    NegativeControlFailed,
    /// Model proposed `Rejected` without contradictory measured evidence.
    MissingContradictoryEvidence,
}

/// Facts collected from retained observations and passed to the pure gate.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent evidence-role predicates evaluated separately by the pure gate"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceRoleLookup {
    /// Whether the follow-up tool execution succeeded.
    pub tool_succeeded: bool,
    /// Number of resolved supporting references for the evaluated hypothesis.
    pub supporting_refs_count: usize,
    /// Number of resolved contradictory references for the evaluated hypothesis.
    pub contradictory_refs_count: usize,
    /// Whether every collector required by the evaluated tool is `Captured`.
    pub required_collector_ok: bool,
    /// Whether a control/baseline observation is present.
    pub baseline_ref_present: bool,
    /// Whether a proof observation is present.
    pub proof_ref_present: bool,
    /// Whether the recorded baseline and proof values actually differ.
    pub baseline_and_proof_differ: bool,
    /// Whether a positive/negative control observation is present.
    pub negative_control_present: bool,
    /// Whether the positive/negative control succeeded (for example, live owner session).
    pub negative_control_passed: bool,
    /// Whether an explicit deterministic rule falsifies the hypothesis.
    pub deterministic_falsified: bool,
}

impl EvidenceRoleLookup {
    /// Constructs a lookup for standard `ObservationPresence` tool evaluations.
    #[must_use]
    pub const fn for_observation(
        tool_succeeded: bool,
        required_collector_ok: bool,
        refs_count: usize,
    ) -> Self {
        Self {
            tool_succeeded,
            supporting_refs_count: refs_count,
            contradictory_refs_count: refs_count,
            required_collector_ok,
            baseline_ref_present: false,
            proof_ref_present: false,
            baseline_and_proof_differ: false,
            negative_control_present: false,
            negative_control_passed: false,
            deterministic_falsified: false,
        }
    }
}

/// Result returned by [`evaluate_evidence_gate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateVerdict {
    /// Final persisted hypothesis status after applying deterministic gating.
    pub status: HypothesisStatus,
    /// Reason code explaining acceptance or downgrade.
    pub reason: GateReason,
    /// Named missing evidence roles when downgraded to `Inconclusive`.
    pub missing_roles: Vec<String>,
    /// Code-generated factual explanation when overriding a model verdict.
    pub factual_summary: Option<String>,
}

impl GateVerdict {
    const fn accept(status: HypothesisStatus) -> Self {
        Self {
            status,
            reason: GateReason::Accepted,
            missing_roles: Vec::new(),
            factual_summary: None,
        }
    }

    fn inconclusive(reason: GateReason, role: &str, summary: String) -> Self {
        Self {
            status: HypothesisStatus::Inconclusive,
            reason,
            missing_roles: vec![role.to_owned()],
            factual_summary: Some(summary),
        }
    }
}

/// Checks whether the collectors required by `tool` recorded `Captured` observations.
///
/// Any `Skipped`, `Unavailable` or `Failed` outcome blocks `Supported`/`Rejected`.
#[must_use]
pub fn required_collector_captured(snapshot: &EvidenceSnapshot, tool: &str) -> bool {
    let browser_tool = matches!(
        tool,
        "query_browser_timeline"
            | "query_request_chains"
            | "query_failed_dependencies"
            | "query_rendered_content"
            | "query_interactive_elements"
            | "query_application_state"
            | "query_interaction_trace"
            | "query_element_geometry"
            | "query_accessibility_nodes"
            | "query_storage_and_cookies"
            | "query_third_party_origins"
            | "query_security_posture"
            | "query_security_challenge"
            | "query_performance_attribution"
            | "query_media_and_fonts"
            | "query_indexability_authority"
            | "query_structured_data"
            | "query_responsive_comparison"
            | "query_link_graph"
            | "query_visual_artifacts"
            | "query_service_worker_lifecycle"
            | "inspect_browser_runtime"
    );
    if browser_tool {
        return matches!(snapshot.browser, CollectorOutcome::Captured { .. });
    }
    if tool == "query_tls_and_caa" {
        return matches!(snapshot.tls, CollectorOutcome::Captured { .. });
    }
    matches!(snapshot.http, CollectorOutcome::Captured { .. })
}

/// Pure ADR 0053 gate evaluating a candidate hypothesis status against evidence roles.
#[must_use]
pub fn evaluate_evidence_gate(
    proposed: HypothesisStatus,
    requirement: EvidenceRequirement,
    lookup: &EvidenceRoleLookup,
) -> GateVerdict {
    if !lookup.tool_succeeded {
        return GateVerdict::inconclusive(
            GateReason::ToolFailed,
            "tool_execution",
            "Follow-up tool failed or produced no usable evidence; hypothesis remains inconclusive."
                .to_owned(),
        );
    }

    match proposed {
        HypothesisStatus::Proposed | HypothesisStatus::Inconclusive => {
            GateVerdict::accept(proposed)
        }
        HypothesisStatus::Supported => gate_supported(requirement, lookup),
        HypothesisStatus::Rejected => gate_rejected(lookup),
    }
}

fn gate_supported(requirement: EvidenceRequirement, lookup: &EvidenceRoleLookup) -> GateVerdict {
    if !lookup.required_collector_ok {
        return GateVerdict::inconclusive(
            GateReason::CollectorUnavailableOrFailed,
            "captured_collector",
            "Required collector outcome was skipped, unavailable or failed; hypothesis cannot be marked supported."
                .to_owned(),
        );
    }
    match requirement {
        EvidenceRequirement::ObservationPresence => {
            if lookup.supporting_refs_count == 0 {
                return GateVerdict::inconclusive(
                    GateReason::NoEvidenceCited,
                    "observation_presence",
                    "Proposed supported verdict cited no resolved captured evidence; downgraded to inconclusive."
                        .to_owned(),
                );
            }
            GateVerdict::accept(HypothesisStatus::Supported)
        }
        EvidenceRequirement::BaselineContrast => {
            if !lookup.baseline_ref_present {
                return GateVerdict::inconclusive(
                    GateReason::MissingBaselineControl,
                    "baseline_control",
                    "BaselineContrast claim lacks a resolved baseline/control observation; downgraded to inconclusive."
                        .to_owned(),
                );
            }
            if !lookup.proof_ref_present {
                return GateVerdict::inconclusive(
                    GateReason::MissingProofObservation,
                    "proof_observation",
                    "BaselineContrast claim lacks a resolved proof observation; downgraded to inconclusive."
                        .to_owned(),
                );
            }
            if !lookup.baseline_and_proof_differ {
                return GateVerdict::inconclusive(
                    GateReason::IdenticalBaselineAndProof,
                    "baseline_contrast_difference",
                    "Baseline and proof observations did not differ; downgraded to inconclusive."
                        .to_owned(),
                );
            }
            GateVerdict::accept(HypothesisStatus::Supported)
        }
        EvidenceRequirement::NegativeControl => {
            if lookup.supporting_refs_count == 0 {
                return GateVerdict::inconclusive(
                    GateReason::NoEvidenceCited,
                    "observation_presence",
                    "NegativeControl claim cited no resolved evidence; downgraded to inconclusive."
                        .to_owned(),
                );
            }
            if !lookup.negative_control_present {
                return GateVerdict::inconclusive(
                    GateReason::MissingNegativeControl,
                    "negative_control",
                    "Claim requires a passing positive/negative control observation that is missing; downgraded to inconclusive."
                        .to_owned(),
                );
            }
            if !lookup.negative_control_passed {
                return GateVerdict::inconclusive(
                    GateReason::NegativeControlFailed,
                    "passing_control_session",
                    "Control check failed (for example, expired owner session); downgraded to inconclusive."
                        .to_owned(),
                );
            }
            GateVerdict::accept(HypothesisStatus::Supported)
        }
    }
}

fn gate_rejected(lookup: &EvidenceRoleLookup) -> GateVerdict {
    if !lookup.required_collector_ok {
        return GateVerdict::inconclusive(
            GateReason::CollectorUnavailableOrFailed,
            "captured_collector",
            "Required collector outcome was skipped, unavailable or failed; absence of evidence cannot reject a hypothesis."
                .to_owned(),
        );
    }
    if lookup.contradictory_refs_count == 0 && !lookup.deterministic_falsified {
        return GateVerdict::inconclusive(
            GateReason::MissingContradictoryEvidence,
            "contradictory_evidence",
            "Proposed rejected verdict lacks contradictory measured evidence; absence of a defect is inconclusive."
                .to_owned(),
        );
    }
    GateVerdict::accept(HypothesisStatus::Rejected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_contrast_rejects_missing_baseline_or_identical_values() {
        let missing = EvidenceRoleLookup {
            tool_succeeded: true,
            supporting_refs_count: 1,
            contradictory_refs_count: 0,
            required_collector_ok: true,
            baseline_ref_present: false,
            proof_ref_present: true,
            baseline_and_proof_differ: false,
            negative_control_present: false,
            negative_control_passed: false,
            deterministic_falsified: false,
        };
        let v = evaluate_evidence_gate(
            HypothesisStatus::Supported,
            EvidenceRequirement::BaselineContrast,
            &missing,
        );
        assert_eq!(v.status, HypothesisStatus::Inconclusive);
        assert_eq!(v.reason, GateReason::MissingBaselineControl);
        assert_eq!(v.missing_roles, vec!["baseline_control"]);

        let same = EvidenceRoleLookup {
            baseline_ref_present: true,
            ..missing
        };
        let v2 = evaluate_evidence_gate(
            HypothesisStatus::Supported,
            EvidenceRequirement::BaselineContrast,
            &same,
        );
        assert_eq!(v2.status, HypothesisStatus::Inconclusive);
        assert_eq!(v2.reason, GateReason::IdenticalBaselineAndProof);
    }

    #[test]
    fn failed_or_skipped_collector_forces_inconclusive() {
        let lookup = EvidenceRoleLookup::for_observation(true, false, 2);
        let supported = evaluate_evidence_gate(
            HypothesisStatus::Supported,
            EvidenceRequirement::ObservationPresence,
            &lookup,
        );
        assert_eq!(supported.status, HypothesisStatus::Inconclusive);
        assert_eq!(supported.reason, GateReason::CollectorUnavailableOrFailed);
        let rejected = evaluate_evidence_gate(
            HypothesisStatus::Rejected,
            EvidenceRequirement::ObservationPresence,
            &lookup,
        );
        assert_eq!(rejected.status, HypothesisStatus::Inconclusive);
        assert_eq!(rejected.reason, GateReason::CollectorUnavailableOrFailed);
    }

    #[test]
    fn expired_owner_control_downgrades_negative_control_claim() {
        let expired = EvidenceRoleLookup {
            tool_succeeded: true,
            supporting_refs_count: 1,
            contradictory_refs_count: 0,
            required_collector_ok: true,
            baseline_ref_present: true,
            proof_ref_present: true,
            baseline_and_proof_differ: true,
            negative_control_present: true,
            negative_control_passed: false,
            deterministic_falsified: false,
        };
        let v = evaluate_evidence_gate(
            HypothesisStatus::Supported,
            EvidenceRequirement::NegativeControl,
            &expired,
        );
        assert_eq!(v.status, HypothesisStatus::Inconclusive);
        assert_eq!(v.reason, GateReason::NegativeControlFailed);
        assert_eq!(v.missing_roles, vec!["passing_control_session"]);

        let valid = EvidenceRoleLookup {
            negative_control_passed: true,
            ..expired
        };
        let ok = evaluate_evidence_gate(
            HypothesisStatus::Supported,
            EvidenceRequirement::NegativeControl,
            &valid,
        );
        assert_eq!(ok.status, HypothesisStatus::Supported);
        assert_eq!(ok.reason, GateReason::Accepted);
    }

    #[test]
    fn rejected_without_contradiction_downgrades_to_inconclusive() {
        let empty = EvidenceRoleLookup::for_observation(true, true, 0);
        let v = evaluate_evidence_gate(
            HypothesisStatus::Rejected,
            EvidenceRequirement::ObservationPresence,
            &empty,
        );
        assert_eq!(v.status, HypothesisStatus::Inconclusive);
        assert_eq!(v.reason, GateReason::MissingContradictoryEvidence);

        let falsified = EvidenceRoleLookup {
            deterministic_falsified: true,
            ..empty
        };
        let ok = evaluate_evidence_gate(
            HypothesisStatus::Rejected,
            EvidenceRequirement::ObservationPresence,
            &falsified,
        );
        assert_eq!(ok.status, HypothesisStatus::Rejected);
    }
}
