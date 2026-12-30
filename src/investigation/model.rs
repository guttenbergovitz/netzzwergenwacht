//! Investigation domain model: identifiers, budget, hypotheses, reports and raw model decisions.

use crate::analysis::AuditReport;
use crate::brigade::DwarfId;
use crate::discovery::{DiscoveredPage, SystemicIssue};
use crate::domain::{AnalyserResult, AuditTarget, EvidenceRef, EvidenceSnapshot, RuleId};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{ExecutiveBrief, InvestigationEvent, ReleaseReadinessAssessment, RemediationTask};

pub(crate) const CLOSE_TAG: &str = "</untrusted_audit_evidence>";

pub(super) static INV_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Unique identifier for an investigation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationId(pub String);

/// Lifecycle state of an agentic investigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationState {
    /// Request accepted.
    Requested,
    /// Scope and policy validated.
    Scoped,
    /// Initial reconnaissance planned.
    Planned,
    /// Active diagnostic collection and tool execution.
    Investigating,
    /// Hypothesis evaluation against collected evidence.
    Evaluating,
    /// Report assembly.
    Reporting,
    /// Completed within budget.
    Completed,
    /// Completed with partial evidence or skipped follow-ups.
    PartiallyCompleted,
    /// Terminated because an explicit budget cap was reached.
    BudgetExhausted,
    /// Cancelled externally.
    Cancelled,
    /// Failed before producing usable results.
    Failed,
}

/// Default total estimated input-token cap per investigation when unspecified (C-08/09).
pub const DEFAULT_MAX_INPUT_TOKENS: u32 = 65_536;

/// Resource bounds governing an agentic investigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationBudget {
    /// Maximum number of typed diagnostic tool invocations.
    pub max_tool_calls: usize,
    /// Maximum number of LLM reasoning turns.
    pub max_llm_turns: usize,
    /// End-to-end wall-clock deadline.
    pub max_duration: Duration,
    /// Per-turn completion token limit.
    pub max_tokens: u32,
    /// Optional total estimated input-token cap across all LLM turns (defaults to `65_536`).
    #[serde(default)]
    pub max_input_tokens: Option<u32>,
    /// Optional explicit follow-up budget caps (ADR 0055); defaults derive from total budget.
    #[serde(default)]
    pub followup_limits: Option<super::acquisition::FollowUpBudgetLimits>,
}

impl InvestigationBudget {
    /// Effective total estimated input-token cap for this investigation.
    #[must_use]
    pub const fn effective_max_input_tokens(self) -> u64 {
        match self.max_input_tokens {
            Some(cap) => cap as u64,
            None => DEFAULT_MAX_INPUT_TOKENS as u64,
        }
    }
}

/// Runtime budget ledger enforced outside the LLM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLedger {
    /// Configured bounds.
    pub budget: InvestigationBudget,
    /// Tool invocations consumed so far.
    pub tool_calls_used: usize,
    /// LLM turns consumed so far (including specialist consultations).
    pub llm_turns_used: usize,
    /// Cumulative estimated prompt/input tokens consumed so far (`bytes.div_ceil(4)` when
    /// provider usage counts are unavailable).
    #[serde(default)]
    pub input_tokens_used: u64,
}

/// Which investigation budget ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum BudgetExhausted {
    /// Wall-clock allowance spent.
    #[error("investigation max_duration budget exhausted")]
    Duration,
    /// Diagnostic tool call allowance spent.
    #[error("investigation max_tool_calls budget exhausted")]
    ToolCalls,
    /// LLM turn allowance spent.
    #[error("investigation max_llm_turns budget exhausted")]
    LlmTurns,
    /// Estimated input-token allowance spent.
    #[error("investigation max_input_tokens budget exhausted")]
    InputTokens,
}

/// Why one LLM-assisted investigation step failed.
#[derive(Debug, thiserror::Error)]
pub(super) enum StepError {
    /// The provider could not answer.
    #[error("{0}")]
    Provider(#[from] crate::intelligence::ProviderError),
    /// The provider answered with something other than the expected JSON.
    #[error("{context}: {source}")]
    InvalidOutput {
        /// What was being parsed.
        context: &'static str,
        /// Parser error.
        source: serde_json::Error,
    },
    /// A hard budget bound prevented sending the model request.
    #[error("{0}")]
    Budget(#[from] BudgetExhausted),
}

/// Evaluation outcome of a [`DiagnosticHypothesis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus {
    /// Formulated from initial observations, awaiting follow-up evidence.
    Proposed,
    /// Supported by follow-up diagnostic evidence.
    Supported,
    /// Contradicted or unsupported by follow-up diagnostic evidence.
    Rejected,
    /// Follow-up evidence was unavailable, failed, or ambiguous.
    Inconclusive,
}

/// Falsifiable diagnostic hypothesis linking an observation to a follow-up tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticHypothesis {
    /// Stable hypothesis identifier within the investigation.
    pub id: String,
    /// Deterministic rule or observation that triggered this hypothesis.
    pub originating_rule: RuleId,
    /// Whether `originating_rule` was verified in the deterministic report.
    pub originating_rule_verified: bool,
    /// Proposed explanation to test.
    pub proposed_explanation: String,
    /// Typed diagnostic tool selected to test this hypothesis.
    pub requested_tool: String,
    /// Follow-up `AcquisitionIntent` identifier executed for this hypothesis (ADR 0055).
    #[serde(default)]
    pub acquisition_intent_id: Option<String>,
    /// Concrete catalogue `ToolId` executed through `invoke_tool`, when applicable.
    #[serde(default)]
    pub catalog_tool_id: Option<String>,
    /// Current evaluation status.
    pub status: HypothesisStatus,
    /// Evidence-backed evaluation summary.
    pub evaluation_summary: Option<String>,
    /// Supporting evidence references (populated only when `Supported`).
    pub supporting_evidence: Vec<EvidenceRef>,
    /// Contradictory evidence references (populated only when `Rejected`).
    pub contradictory_evidence: Vec<EvidenceRef>,
    /// Evidence gaps recorded when observations were absent or insufficient.
    #[serde(default)]
    pub missing_evidence: Vec<String>,
    /// Declared evidence role requirement evaluated by the ADR 0053 gate.
    #[serde(default)]
    pub evidence_requirement: super::evidence_gate::EvidenceRequirement,
    /// Machine-readable reason code from the ADR 0053 gate, when evaluated.
    #[serde(default)]
    pub gate_reason: Option<super::evidence_gate::GateReason>,
}

/// Audit trail entry for a single typed diagnostic tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInvocationRecord {
    /// Typed tool identifier.
    pub tool_id: String,
    /// Follow-up `AcquisitionIntent` ID that produced this trace entry (ADR 0055).
    #[serde(default)]
    pub acquisition_intent_id: Option<String>,
    /// Owning specialist dwarf.
    pub dwarf_id: DwarfId,
    /// Whether policy and budget authorised the call.
    pub authorised: bool,
    /// Whether the tool produced usable evidence.
    pub succeeded: bool,
    /// Concise execution summary.
    pub summary: String,
    /// Whether the tool was selected after an explicit or automatic RAG result.
    #[serde(default)]
    pub via_search: bool,
    /// 1-based rank returned by `SearchTools` when selected from retrieval results.
    #[serde(default)]
    pub retrieved_rank: Option<u16>,
}

/// Per-investigation diagnostics measuring dynamic tool catalogue and RAG use.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CatalogueDiagnostics {
    /// Number of `SearchTools` calls executed.
    pub search_calls: u64,
    /// Number of `DescribeTool` calls executed.
    pub describe_calls: u64,
    /// Number of `InvokeTool` requests reaching dispatch.
    pub invoke_calls: u64,
    /// `InvokeTool` calls whose `tool_id` appeared in an earlier `SearchTools` result.
    pub invoke_from_search_count: u64,
    /// `InvokeTool` calls whose `tool_id` appeared in the automatic RAG shortlist.
    pub invoke_from_shortlist_count: u64,
    /// `InvokeTool` requests naming an unknown `tool_id`.
    pub unknown_tool_attempts: u64,
    /// `InvokeTool` requests refused by policy, budget, scope or path gates.
    pub policy_refusals: u64,
    /// `SearchTools` queries served by the deterministic fallback ranker.
    pub embedder_fallbacks: u64,
    /// Level 3 proposals generated without execution.
    pub l3_proposal_count: u64,
}

/// Domain-specific contribution recorded by an activated specialist dwarf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecialistContribution {
    /// Contributing specialist dwarf.
    pub dwarf_id: DwarfId,
    /// Analytical focus for this contribution.
    pub focus: String,
    /// Concrete observations derived from captured evidence.
    pub observations: Vec<String>,
    /// Explicit remaining uncertainty.
    pub uncertainty: String,
}

/// Shared structured context exchanged between `KommandantZwerg` and tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationContext {
    /// Investigation identifier.
    pub id: InvestigationId,
    /// Validated target.
    pub target: AuditTarget,
    /// Stakeholder objective.
    pub objective: String,
    /// Current lifecycle state.
    pub state: InvestigationState,
    /// Latest collected evidence snapshot (preserving initial and follow-up evidence).
    pub snapshot: Option<EvidenceSnapshot>,
    /// Initial Level 1 deterministic report.
    pub initial_report: Option<AuditReport>,
    /// Additional specialist results gathered during investigation.
    pub follow_up_results: Vec<AnalyserResult>,
    /// Pages discovered during optional multi-page crawl.
    pub discovered_pages: Vec<DiscoveredPage>,
    /// Systemic cross-page issues identified during crawl.
    pub systemic_issues: Vec<SystemicIssue>,
    /// Specialist contributions recorded during the investigation.
    pub specialists: Vec<SpecialistContribution>,
    /// Hypotheses formulated and evaluated during the investigation.
    pub hypotheses: Vec<DiagnosticHypothesis>,
    /// Complete trace of tool invocations.
    pub tool_trace: Vec<ToolInvocationRecord>,
    /// Chronological execution events.
    pub events: Vec<InvestigationEvent>,
    /// Budget consumption ledger.
    pub ledger: BudgetLedger,
    /// Dynamic tool catalogue and retrieval metrics collected during the run.
    pub catalogue_diagnostics: CatalogueDiagnostics,
    /// Typed follow-up acquisition intents tracked by orchestrator scheduler.
    pub acquisition_intents: Vec<super::acquisition::AcquisitionIntent>,
    /// Follow-up vs baseline budget usage snapshot (present once intents were scheduled).
    pub followup_budget: Option<super::acquisition::FollowUpBudgetSnapshot>,
    /// Pending or resolved Level 3 approval requests during the mission.
    #[serde(default)]
    pub approval_requests: Vec<super::escalation::ApprovalRequest>,
    /// Recorded operator decisions for Level 3 approvals (auditable).
    #[serde(default)]
    pub operator_decisions: Vec<super::escalation::OperatorDecision>,
    /// Number of spoofed boundary tokens or legacy delimiter tags neutralised during LLM framing.
    #[serde(default)]
    pub boundary_spoof_attempts: u64,
}

/// Final structured output of an agentic investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationReport {
    /// Investigation identifier.
    pub id: InvestigationId,
    /// Validated target.
    pub target: AuditTarget,
    /// Stakeholder objective.
    pub objective: String,
    /// Final lifecycle state.
    pub state: InvestigationState,
    /// Preserved evidence snapshot including follow-up Level 2 captures.
    ///
    /// Retention is explicit: `Some` means the authoritative evidence survives with the
    /// report so an operator can re-query it offline, and `None` means the evidence was
    /// intentionally omitted (for example after a pre-collection failure) rather than
    /// that the investigation observed nothing. Consumers must not read an absent
    /// snapshot as an empty capture.
    pub snapshot: Option<EvidenceSnapshot>,
    /// Initial Level 1 deterministic report.
    pub initial_report: Option<AuditReport>,
    /// Additional specialist results.
    pub follow_up_results: Vec<AnalyserResult>,
    /// Pages discovered during optional multi-page crawl.
    pub discovered_pages: Vec<DiscoveredPage>,
    /// Systemic cross-page issues identified during crawl.
    pub systemic_issues: Vec<SystemicIssue>,
    /// Specialist contributions recorded during the investigation.
    pub specialists: Vec<SpecialistContribution>,
    /// Evaluated hypotheses.
    pub hypotheses: Vec<DiagnosticHypothesis>,
    /// Complete tool execution trace.
    pub tool_trace: Vec<ToolInvocationRecord>,
    /// Chronological execution events.
    pub events: Vec<InvestigationEvent>,
    /// Budget consumption summary.
    pub ledger: BudgetLedger,
    /// Dynamic tool catalogue and RAG retrieval metrics.
    #[serde(default)]
    pub catalogue_diagnostics: CatalogueDiagnostics,
    /// Typed follow-up acquisition intents (empty for historical reports).
    #[serde(default)]
    pub acquisition_intents: Vec<super::acquisition::AcquisitionIntent>,
    /// Dual budget usage snapshot for follow-up and baseline pools.
    #[serde(default)]
    pub followup_budget: Option<super::acquisition::FollowUpBudgetSnapshot>,
    /// Level 3 approval requests raised during the run.
    #[serde(default)]
    pub approval_requests: Vec<super::escalation::ApprovalRequest>,
    /// Operator decisions persisted for audit (principal, timestamp, spec hash).
    #[serde(default)]
    pub operator_decisions: Vec<super::escalation::OperatorDecision>,
    /// Number of spoofed boundary tokens or legacy delimiter tags neutralised during LLM framing.
    #[serde(default)]
    pub boundary_spoof_attempts: u64,
    /// Evidence-set version bound to this report narrative (`0` = unversioned legacy report).
    #[serde(default)]
    pub evidence_version: u64,
    /// Canonical SHA-256 hex digest over cited evidence refs and hypothesis states (ADR 0054).
    #[serde(default)]
    pub evidence_digest: String,
    /// `true` when generated from an omitted or partial snapshot (ADR 0054).
    #[serde(default)]
    pub evidence_partial: bool,
    /// Stakeholder-facing executive brief.
    pub executive_brief: ExecutiveBrief,
    /// Defensible release readiness assessment.
    pub release_readiness: ReleaseReadinessAssessment,
    /// Backlog-ready remediation tasks.
    pub remediation_tasks: Vec<RemediationTask>,
    /// `KommandantZwerg` conclusion grounded in observed evidence.
    pub conclusion: String,
    /// Why the run's evidence could not be retained in the evidence store, if it was not.
    ///
    /// Set by the caller after persistence; a run whose evidence was lost fails acceptance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct RawHypothesisDecision {
    #[serde(default)]
    pub(super) ready_to_conclude: bool,
    #[serde(default)]
    pub(super) originating_rule: String,
    #[serde(default)]
    pub(super) proposed_explanation: String,
    #[serde(default)]
    pub(super) requested_tool: String,
    #[serde(default)]
    pub(super) tool_arguments: Option<serde_json::Value>,
    #[serde(default)]
    pub(super) conclusion: Option<String>,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "One \"cited\" flag per evidence family in the model JSON contract"
)]
#[derive(Debug, Deserialize)]
pub(super) struct RawEvaluationDecision {
    pub(super) status: HypothesisStatus,
    #[serde(default)]
    pub(super) timeline_sequences: Vec<u32>,
    #[serde(default)]
    pub(super) rendered_block_nodes: Vec<u32>,
    #[serde(default)]
    pub(super) source_rendered_roles: Vec<String>,
    #[serde(default)]
    pub(super) interactive_element_nodes: Vec<u32>,
    #[serde(default)]
    pub(super) application_state_cited: bool,
    #[serde(default)]
    pub(super) interaction_step_indices: Vec<u32>,
    #[serde(default)]
    pub(super) geometry_element_nodes: Vec<u32>,
    #[serde(default)]
    pub(super) accessibility_node_indices: Vec<u32>,
    #[serde(default)]
    pub(super) cookie_or_storage_names: Vec<String>,
    #[serde(default)]
    pub(super) third_party_origins: Vec<String>,
    #[serde(default)]
    pub(super) security_posture_cited: bool,
    #[serde(default)]
    pub(super) security_challenge_cited: bool,
    #[serde(default)]
    pub(super) performance_attribution_cited: bool,
    #[serde(default)]
    pub(super) media_or_font_keys: Vec<u32>,
    #[serde(default)]
    pub(super) indexability_authority_cited: bool,
    #[serde(default)]
    pub(super) structured_entity_indices: Vec<u32>,
    #[serde(default)]
    pub(super) responsive_anomaly_nodes: Vec<u32>,
    #[serde(default)]
    pub(super) link_or_form_indices: Vec<u32>,
    #[serde(default, rename = "visual_artifacts_cited")]
    pub(super) visual_artefacts_cited: bool,
    #[serde(default)]
    pub(super) service_worker_cited: bool,
    #[serde(default)]
    pub(super) tls_and_caa_cited: bool,
    pub(super) evaluation_summary: String,
    pub(super) conclusion: String,
}

pub(crate) const OFFLINE_QUERY_TOOLS: &[&str] = &[
    "query_browser_timeline",
    "query_request_chains",
    "query_failed_dependencies",
    "query_rendered_content",
    "compare_source_and_rendered",
    "query_interactive_elements",
    "query_application_state",
    "query_interaction_trace",
    "query_element_geometry",
    "query_accessibility_nodes",
    "query_storage_and_cookies",
    "query_third_party_origins",
    "query_security_posture",
    "query_security_challenge",
    "query_performance_attribution",
    "query_media_and_fonts",
    "query_indexability_authority",
    "query_structured_data",
    "query_responsive_comparison",
    "query_link_graph",
    "query_visual_artifacts",
    "query_service_worker_lifecycle",
    "query_tls_and_caa",
];

impl InvestigationId {
    pub(super) fn generate(host: &str) -> Self {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let seq = INV_COUNTER.fetch_add(1, Ordering::Relaxed);
        Self(format!("inv-{host}-{millis}-{seq}"))
    }
}

impl Default for InvestigationBudget {
    fn default() -> Self {
        Self {
            max_tool_calls: 5,
            max_llm_turns: 6,
            max_duration: Duration::from_secs(90),
            max_tokens: 4_096,
            max_input_tokens: None,
            followup_limits: None,
        }
    }
}

impl BudgetLedger {
    /// Creates a fresh ledger for `budget`.
    #[must_use]
    pub fn new(budget: InvestigationBudget) -> Self {
        Self {
            budget,
            tool_calls_used: 0,
            llm_turns_used: 0,
            input_tokens_used: 0,
        }
    }

    /// Conservative UTF-8 byte-based token estimate (`ceil(bytes / 4)`) used when provider
    /// usage counts are unavailable.
    #[must_use]
    pub fn estimate_tokens(input_bytes: usize) -> u64 {
        u64::try_from(input_bytes.div_ceil(4)).unwrap_or(u64::MAX)
    }

    /// Remaining estimated input tokens before hitting `max_input_tokens`.
    #[must_use]
    pub const fn remaining_input_tokens(&self) -> u64 {
        self.budget
            .effective_max_input_tokens()
            .saturating_sub(self.input_tokens_used)
    }

    pub(super) fn remaining_duration(&self, started: Instant) -> Duration {
        self.budget.max_duration.saturating_sub(started.elapsed())
    }

    pub(super) fn try_consume_tool(
        &mut self,
        started: Instant,
    ) -> Result<Duration, BudgetExhausted> {
        let rem = self.remaining_duration(started);
        if rem.is_zero() {
            return Err(BudgetExhausted::Duration);
        }
        if self.tool_calls_used >= self.budget.max_tool_calls {
            return Err(BudgetExhausted::ToolCalls);
        }
        self.tool_calls_used += 1;
        Ok(rem)
    }

    pub(super) fn try_consume_llm(
        &mut self,
        started: Instant,
    ) -> Result<Duration, BudgetExhausted> {
        self.try_consume_llm_with_input(started, 0)
    }

    pub(super) fn try_consume_llm_with_input(
        &mut self,
        started: Instant,
        input_bytes: usize,
    ) -> Result<Duration, BudgetExhausted> {
        let rem = self.remaining_duration(started);
        if rem.is_zero() {
            return Err(BudgetExhausted::Duration);
        }
        if self.llm_turns_used >= self.budget.max_llm_turns {
            return Err(BudgetExhausted::LlmTurns);
        }
        let est = Self::estimate_tokens(input_bytes);
        if self.input_tokens_used.saturating_add(est) > self.budget.effective_max_input_tokens() {
            return Err(BudgetExhausted::InputTokens);
        }
        self.llm_turns_used += 1;
        self.input_tokens_used = self.input_tokens_used.saturating_add(est);
        Ok(rem)
    }

    pub(super) fn record_input_bytes(&mut self, input_bytes: usize) {
        let est = Self::estimate_tokens(input_bytes);
        self.input_tokens_used = self.input_tokens_used.saturating_add(est);
    }
}
