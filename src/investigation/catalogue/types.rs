//! Typed identifiers, metadata and contracts for the dynamic tool catalogue.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::brigade::DwarfId;

use super::super::model::BudgetLedger;

/// Version of the catalogue entry schema contract.
pub const CATALOGUE_SCHEMA_VERSION: u32 = 1;

/// Default `top_k` for `SearchTools`.
pub const DEFAULT_SEARCH_TOP_K: usize = 5;

/// Hard maximum `top_k` for `SearchTools`.
pub const MAX_SEARCH_TOP_K: usize = 10;

/// Hard cap on the natural-language length of a `SearchTools` query.
pub const MAX_SEARCH_QUERY_CHARS: usize = 512;

/// Error returned by catalogue operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ToolCatalogueError {
    /// A tool identifier failed lexical validation.
    #[error("invalid tool_id `{0}`: expected 1..=64 ASCII letters, digits, `_` or `-`")]
    InvalidToolId(String),
    /// A tool identifier is not registered in the catalogue.
    #[error("unknown tool_id `{0}`")]
    UnknownTool(String),
    /// A catalogue context carries an unsupported schema version.
    #[error("unsupported tool schema_version {0}")]
    SchemaVersionMismatch(u32),
    /// Tool arguments failed strict typed deserialisation.
    #[error("invalid arguments for `{tool_id}`: {reason}")]
    InvalidArguments {
        /// Tool whose arguments failed validation.
        tool_id: String,
        /// Deserialisation failure detail (never echoes secret values).
        reason: String,
    },
    /// Embedder configuration was rejected before any network call.
    #[error("invalid embedder configuration: {0}")]
    InvalidEmbedderConfig(String),
}

/// Typed catalogue tool identifier (`ToolId` newtype on the `RuleId` pattern).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ToolId(String);

impl ToolId {
    /// Validates a non-empty ASCII identifier (letters, digits, `_`, `-`, max 64 chars).
    ///
    /// # Errors
    ///
    /// Returns [`ToolCatalogueError::InvalidToolId`] when `value` is empty, exceeds 64
    /// characters or contains characters outside ASCII letters, digits, `_` and `-`.
    pub fn new(value: impl Into<String>) -> Result<Self, ToolCatalogueError> {
        let raw = value.into();
        let valid = !raw.is_empty()
            && raw.len() <= 64
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if valid {
            Ok(Self(raw))
        } else {
            Err(ToolCatalogueError::InvalidToolId(raw))
        }
    }

    /// Infallible constructor reserved for compile-time-checked static registry literals.
    pub(crate) fn from_static(value: &str) -> Self {
        Self(value.to_owned())
    }

    /// Returns the string slice of the identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ToolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Cost band of a catalogue tool, shared with follow-up budget scheduling (ADR 0055).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CostClass {
    /// Cheap local read over already retained evidence or configuration.
    Low,
    /// Moderate cost, bounded follow-up fetch or computation.
    Medium,
    /// Expensive crawl, subprocess instrumentation or broad recheck.
    High,
}

/// Safety rung mapped to the L0–L3 ladder of ADR 0056.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Default,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SafetyTier {
    /// Pure read-only inspection of retained or local configuration state.
    #[default]
    L0,
    /// Read-only network or instrument acquisition against the authorised origin.
    L1,
    /// Deeper interactive or state-observing probes under explicit policy.
    L2,
    /// Mutating or active security proposals requiring explicit operator approval.
    L3,
}

impl SafetyTier {
    /// Canonical lower-case label matching the serialised form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L0 => "l0",
            Self::L1 => "l1",
            Self::L2 => "l2",
            Self::L3 => "l3",
        }
    }
}

/// Capability family a catalogue tool belongs to.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ToolFamily {
    /// Offline queries over the retained `EvidenceSnapshot`.
    OfflineEvidence,
    /// Bounded instrument or HTTP acquisition tools.
    InstrumentAcquisition,
    /// Statistical computation and historical comparison.
    StatisticsHistory,
    /// Read-only patrol memory, waiver, coverage and budget inspection.
    OperationalRead,
    /// Level 3 proposals that never execute directly.
    ProposalL3,
}

/// Curated registry record describing one real tool capability.
#[derive(Debug, Clone)]
pub struct ToolDefinitionEntry {
    /// Typed tool identifier.
    pub tool_id: ToolId,
    /// Provider-facing name (matches `PortableTool::NAME` or tool name).
    pub name: String,
    /// Owning dwarf in the brigade registry.
    pub dwarf_id: DwarfId,
    /// Capability family.
    pub family: ToolFamily,
    /// Concise model-facing summary.
    pub summary: String,
    /// Curated static NZW-authored documents embedded for retrieval (never page data).
    pub embedding_docs: Vec<String>,
    /// JSON Schema for the typed arguments accepted by this tool.
    pub parameters_schema: serde_json::Value,
    /// Cost band for scheduling and disclosure.
    pub cost_class: CostClass,
    /// Safety rung (L0–L3).
    pub safety_tier: SafetyTier,
    /// External binaries/instruments the tool may need (`node`/`chromium`, `axe`, `lighthouse`).
    pub required_instruments: Vec<&'static str>,
    /// Whether execution performs network I/O.
    pub requires_network: bool,
    /// Catalogue schema version recorded in retrieval metadata.
    pub schema_version: u32,
    /// Internal execution strategy binding this entry to its concrete `Args` and code path.
    pub(crate) kind: ToolKind,
}

/// Execution binding for a catalogue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolKind {
    /// Paged offline snapshot query supporting `offset`.
    PagedSnapshotQuery,
    /// Non-paged offline evidence context query.
    OfflineContextQuery,
    /// Browser waterfall/error query backed by snapshot or optional browser adapter.
    BrowserEvidenceQuery,
    /// Existing `execute_rig_tool` follow-up wrapper taking `{ url }`.
    TargetWrapper,
    /// Existing `VerifyFindingTool` (`url` + `rule_id`).
    VerifyFinding,
    /// Existing `InspectPreviousFindingsTool` (`report_path` confined to allowed roots).
    PreviousFindings,
    /// Existing `CalculateDistributionTool` statistics.
    Distribution,
    /// Historical diff of `persistence::diff_reports` against orchestrator baseline.
    BaselineDiff,
    /// Read-only patrol memory summary from configured directory.
    PatrolMemory,
    /// Read-only policy waiver inspection.
    Waivers,
    /// Collector state summary over current snapshot.
    CollectorAvailability,
    /// Budget ledger snapshot.
    BudgetStatus,
    /// Level 3 active probe proposal receipt only.
    ProposalProbeL3,
    /// Level 3 mutating journey proposal receipt only.
    ProposalJourneyL3,
}

/// Non-sensitive reconstruction metadata embedded in vector documents.
///
/// Unknown fields are rejected: a forged vector document cannot smuggle scope, budget,
/// credentials or target URLs through `context` into `PortableToolEmbedding::init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolContextPayload {
    /// Catalogue tool identifier.
    pub tool_id: String,
    /// Catalogue schema version expected at reconstruction time.
    pub schema_version: u32,
}

/// Document stored in Rig's `InMemoryVectorStore` alongside its embedding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolIndexDoc {
    /// Catalogue tool identifier string.
    pub tool_id: String,
    /// Provider-facing tool name.
    pub tool_name: String,
    /// Canonical `DwarfId` short filter name (for `Filter::Eq`).
    pub domain: String,
    /// Safety tier label (`l0`..`l3`) for `Filter::Eq`.
    pub safety_tier: String,
    /// Serialised non-sensitive reconstruction context.
    pub context: serde_json::Value,
}

/// Compact tool card returned by `SearchTools` and automatic RAG shortlists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCard {
    /// Typed tool identifier string.
    pub tool_id: String,
    /// Concise summary of what the tool does.
    pub summary: String,
    /// Cost band of invoking the tool.
    pub cost_class: CostClass,
    /// Safety rung of the tool.
    pub safety_tier: SafetyTier,
    /// Capability family.
    pub family: ToolFamily,
    /// Whether the tool can execute immediately in the current run context.
    pub available_now: bool,
    /// Machine-readable reason execution is currently blocked, when `available_now` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    /// Exact parameter JSON Schema when `include_schemas` was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters_schema: Option<serde_json::Value>,
    /// Retrieval similarity score (present on `SearchTools` results; `None` on static cards).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
}

/// Arguments for `SearchTools`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchToolsArgs {
    /// Natural-language tool search query (purpose or symptom).
    pub query: String,
    /// Optional canonical dwarf filter (for example `"Sicherheits"`, `"Leistungs"`, `"Browser"`).
    #[serde(default)]
    pub domain: Option<String>,
    /// Optional safety rung filter.
    #[serde(default)]
    pub safety_tier: Option<SafetyTier>,
    /// Requested result count (default 5, clamped to 1..=10).
    #[serde(default)]
    pub top_k: Option<usize>,
    /// Whether to include full parameter JSON schemas on returned cards.
    #[serde(default)]
    pub include_schemas: Option<bool>,
}

/// Output of `SearchTools`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchToolsOutput {
    /// Ranked matching tool cards.
    pub results: Vec<ToolCard>,
    /// `true` when a configured neural embedder failed or was rejected and deterministic
    /// feature-hash ranking served the query.
    pub fallback_ranking: bool,
}

/// Arguments for `DescribeTool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DescribeToolArgs {
    /// Exact catalogue `ToolId` string (never fuzzy-matched).
    pub tool_id: String,
}

/// Detailed description of one catalogue tool with its exact parameter schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDescription {
    /// Tool identifier string.
    pub tool_id: String,
    /// Provider-facing tool name.
    pub name: String,
    /// Concise summary.
    pub summary: String,
    /// Exact parameter JSON Schema.
    pub parameters_schema: serde_json::Value,
    /// Cost band.
    pub cost_class: CostClass,
    /// Safety rung.
    pub safety_tier: SafetyTier,
    /// Capability family.
    pub family: ToolFamily,
    /// Immediate executability in the current context.
    pub available_now: bool,
    /// Reason execution is blocked, when `available_now` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    /// Catalogue schema version.
    pub schema_version: u32,
}

/// Arguments for `InvokeTool`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InvokeToolArgs {
    /// Exact catalogue `ToolId` to invoke.
    pub tool_id: String,
    /// Tool-specific arguments matching `DescribeTool`'s `parameters_schema`.
    #[serde(default = "empty_json_object")]
    pub arguments: serde_json::Value,
}

fn empty_json_object() -> serde_json::Value {
    serde_json::json!({})
}

/// Outcome classification of an `InvokeTool` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvokeStatus {
    /// Policy and budget authorised execution and the tool ran.
    Executed,
    /// Policy, scope, budget or availability gate refused execution (zero side effects).
    Refused,
    /// `tool_id` was not present in the catalogue (never fuzzy-matched).
    UnknownTool,
    /// `arguments` failed strict typed deserialisation (zero side effects).
    InvalidArguments,
    /// Level 3 proposal only: receipt returned, no side effect executed.
    ApprovalRequired,
}

/// Structured output of `InvokeTool`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvokeToolOutput {
    /// Requested tool identifier string.
    pub tool_id: String,
    /// Outcome classification.
    pub status: InvokeStatus,
    /// Whether execution was authorised by policy/budget gates.
    pub authorised: bool,
    /// Whether the operation (execution or proposal receipt generation) succeeded.
    pub succeeded: bool,
    /// Concise outcome explanation.
    pub summary: String,
    /// Tool result JSON, when the tool produced one (bounded by caller framing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// Deterministic proposal fingerprint for Level 3 proposals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_fingerprint: Option<String>,
}

/// Canonical dwarf filter name used in `ToolIndexDoc.domain` and `SearchToolsArgs.domain`.
#[must_use]
pub fn dwarf_filter_name(dwarf: DwarfId) -> &'static str {
    match dwarf {
        DwarfId::Netz => "Netz",
        DwarfId::Sicherheits => "Sicherheits",
        DwarfId::Leistungs => "Leistungs",
        DwarfId::Struktur => "Struktur",
        DwarfId::Zugaenglichkeits => "Zugaenglichkeits",
        DwarfId::Such => "Such",
        DwarfId::Inhalts => "Inhalts",
        DwarfId::Gestaltungs => "Gestaltungs",
        DwarfId::Browser => "Browser",
        DwarfId::Dokumentations => "Dokumentations",
        DwarfId::Kommandant => "Kommandant",
    }
}

/// Parses a canonical dwarf filter name; unknown names return `None` (never ignored).
#[must_use]
pub fn parse_dwarf_filter(name: &str) -> Option<DwarfId> {
    [
        DwarfId::Netz,
        DwarfId::Sicherheits,
        DwarfId::Leistungs,
        DwarfId::Struktur,
        DwarfId::Zugaenglichkeits,
        DwarfId::Such,
        DwarfId::Inhalts,
        DwarfId::Gestaltungs,
        DwarfId::Browser,
        DwarfId::Dokumentations,
        DwarfId::Kommandant,
    ]
    .into_iter()
    .find(|d| dwarf_filter_name(*d) == name)
}

/// Runtime snapshot of budgets used by the `inspect_budget_status` read-only tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BudgetStatusView {
    /// Configured maximum tool calls.
    pub max_tool_calls: usize,
    /// Tool calls consumed.
    pub tool_calls_used: usize,
    /// Configured maximum LLM turns.
    pub max_llm_turns: usize,
    /// LLM turns consumed.
    pub llm_turns_used: usize,
    /// Remaining wall-clock budget in milliseconds.
    pub remaining_duration_ms: u64,
}

/// Converts a borrowed budget ledger into a serialisable status view.
pub(crate) fn budget_status_view(ledger: &BudgetLedger, remaining_ms: u64) -> BudgetStatusView {
    BudgetStatusView {
        max_tool_calls: ledger.budget.max_tool_calls,
        tool_calls_used: ledger.tool_calls_used,
        max_llm_turns: ledger.budget.max_llm_turns,
        llm_turns_used: ledger.llm_turns_used,
        remaining_duration_ms: remaining_ms,
    }
}

/// Run availability facts used to populate `available_now` and `unavailable_reason` on cards.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent availability capability flags, not a state machine"
)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AvailabilityContext {
    /// Instruments confirmed present on this host.
    pub available_instruments: std::collections::BTreeSet<String>,
    /// Whether network fetches are permitted for mission targets under the run policy.
    pub policy_allows_network: bool,
    /// Whether a patrol memory directory was supplied by the orchestrator.
    pub patrol_memory_dir_configured: bool,
    /// Whether an orchestrator-loaded baseline report is available for diffing.
    pub baseline_report_present: bool,
    /// Whether an allowed read root for local report files is configured.
    pub allowed_read_roots_configured: bool,
}

impl AvailabilityContext {
    /// Builds an availability context from an instrument set and explicit capability flags.
    #[must_use]
    pub fn from_instruments(
        available_instruments: std::collections::BTreeSet<String>,
        policy_allows_network: bool,
    ) -> Self {
        Self {
            available_instruments,
            policy_allows_network,
            patrol_memory_dir_configured: false,
            baseline_report_present: false,
            allowed_read_roots_configured: false,
        }
    }
}
