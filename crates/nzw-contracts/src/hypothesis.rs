//! Shared Workbench contracts for displaying agentic hypotheses separately from
//! deterministic audit findings (`netzzwergenwacht-e34.3.2`).

use serde::{Deserialize, Serialize};

/// Evaluation outcome of one diagnostic hypothesis, mirroring the engine's
/// `HypothesisStatus` without coupling interfaces to the engine crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisOutcome {
    /// Formulated from initial observations, awaiting follow-up evidence.
    Proposed,
    /// Supported by cited follow-up evidence.
    Supported,
    /// Contradicted or unsupported by follow-up evidence.
    Rejected,
    /// Follow-up evidence was unavailable, failed, or insufficient.
    Inconclusive,
}

impl HypothesisOutcome {
    /// Plain-text label always rendered beside any status styling.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Proposed => "Proposed",
            Self::Supported => "Supported",
            Self::Rejected => "Rejected",
            Self::Inconclusive => "Inconclusive",
        }
    }

    /// CSS class suffix matching this outcome.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Supported => "supported",
            Self::Rejected => "rejected",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// One cited evidence item linked from a hypothesis card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HypothesisEvidenceItem {
    /// Source category label (for example `"http"`, `"browser"`, `"tls"`).
    pub source: String,
    /// Specific observed detail supporting or contradicting the hypothesis.
    pub detail: String,
}

/// Display view of one falsifiable hypothesis with explicit contradictions and gaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HypothesisView {
    /// Stable hypothesis identifier within the investigation.
    pub id: String,
    /// Deterministic rule identifier that prompted the hypothesis.
    pub originating_rule: String,
    /// Whether `originating_rule` existed in the deterministic report.
    pub originating_rule_verified: bool,
    /// Falsifiable explanation under test.
    pub proposed_explanation: String,
    /// Tool or intent identifier requested to test the hypothesis.
    pub requested_tool: String,
    /// Gate-checked outcome.
    pub outcome: HypothesisOutcome,
    /// Optional ADR 0053 evidence-gate reason code label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_reason: Option<String>,
    /// Evaluation summary grounded in follow-up evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation_summary: Option<String>,
    /// Supporting evidence references cited for this hypothesis.
    #[serde(default)]
    pub supporting_evidence: Vec<HypothesisEvidenceItem>,
    /// Contradictory evidence references cited against this hypothesis.
    #[serde(default)]
    pub contradictory_evidence: Vec<HypothesisEvidenceItem>,
    /// Explicit evidence gaps preventing a firmer conclusion.
    #[serde(default)]
    pub missing_evidence: Vec<String>,
}

/// Complete hypothesis board for one investigation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationHypothesisBoard {
    /// Investigation identifier.
    pub investigation_id: String,
    /// Mission objective stated when the investigation started.
    pub objective: String,
    /// Advisory coordinator conclusion (never presented as a deterministic finding).
    pub conclusion: String,
    /// Evaluated hypotheses with supporting, contradictory and missing evidence.
    pub hypotheses: Vec<HypothesisView>,
}
