//! Workbench value types: views, categories, launcher state and row models.

use crate::analysis::AuditReport;
use crate::brigade::{DwarfId, DwarfRole, ZWERGENBRIGADE};
use crate::config::ProviderKind;
use crate::credentials::SessionBuffer;
use crate::domain::{
    Confidence, EvidenceLevel, EvidenceRef, EvidenceSnapshot, Severity, TargetPolicy,
};
use crate::events::{CollectorId, DiagnosticRunMode};
use crate::intelligence::ConnectionOutcome;
use crate::investigation::{HypothesisStatus, InvestigationReport};
use crate::patrol::PatrolReport;
use crate::persistence::RegressionReport;
use crate::tui::sanitize::sanitize_line;
use crate::tui::theme::OperationalStatus;

/// Maximum number of recent diagnostic events retained in the rolling activity ring buffer.
pub const MAX_RECENT_EVENTS: usize = 256;

/// Primary and secondary workbench views (`1`–`9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkbenchView {
    /// `1`: Operational dashboard, surface counters, severity summary, and live activity.
    Overview,
    /// `2`: Die Zwergenbrigade specialist status, checks, findings, and recent operations.
    Brigade,
    /// `3`: Application surface inventory, crawl status, and per-page inspection details.
    Targets,
    /// `4`: Filterable and sortable remediation findings table with evidence cross-references.
    Findings,
    /// `5`: Offline Evidence Explorer powered by the Evidence Query Engine.
    Evidence,
    /// `6`: `KommandantZwerg` hypotheses, specialist contributions, and tool trace.
    Investigation,
    /// `7`: Navigable application and dependency relationship tree.
    Topology,
    /// `8`: Saved audit history and regression comparison (`RegressionReport` + `RenderedTextDiff`).
    History,
    /// `9`: Execution budget, collectors, LLM token ledger, and instrument availability.
    System,
}

/// Evidence families available in the Evidence Explorer (`5:Evidence`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceCategory {
    /// Level 1 HTTP response metadata, redirect chain, headers, and source excerpt.
    Http,
    /// Level 1 TLS certificate subject, issuer, SANs, algorithms, and validity period.
    Tls,
    /// Rendered DOM block segmentation (via `query_rendered_content`, omitting raw `visible_text`).
    RenderedContent,
    /// Source HTML vs rendered DOM content comparison (via `compare_source_and_rendered`).
    SourceRenderedDiff,
    /// Subresource inventory and transfer waterfall (via `query_network_resources`).
    NetworkResources,
    /// Chronological network and runtime event timeline (via `query_browser_timeline`).
    BrowserTimeline,
    /// Multi-hop request chains and failed dependencies (via `query_request_chains` & `query_failed_dependencies`).
    RequestChainsAndFailures,
    /// Console and uncaught runtime errors (via `query_runtime_errors`).
    RuntimeErrors,
    /// Wave IV-B interactive elements, application state, and interaction trace.
    InteractiveAndState,
    /// Wave IV-C visual geometry, overflow/occlusion, and AX node inventory.
    VisualGeometryAndAx,
    /// Wave IV-D security header posture, challenge detection, cookies/storage, and third-party origins.
    SecurityAndPrivacy,
    /// Wave IV-E LCP/CLS/render-blocking attribution and media/font efficiency.
    PerformanceAndMedia,
    /// Wave IV-F SEO indexability authority and JSON-LD/Microdata/social structured data.
    SeoAndStructuredData,
    /// Wave IV-G cross-breakpoint responsive anomalies and rendered link graph.
    ResponsiveAndLinks,
    /// Wave IV-H visual landmark signatures, Service Worker lifecycle, and TLS/CAA diagnostics.
    VisualSwAndTlsCaa,
    /// Core Web Vitals, Navigation Timing, CPU profile, and JS/CSS coverage.
    Performance,
    /// Accessibility tree (`AxTreeSnapshot`) and behavioural keyboard/focus probe.
    Accessibility,
    /// Level 2 Lighthouse performance and audit metrics.
    Lighthouse,
    /// Level 2 `axe-core` rule violations.
    Axe,
}

/// Lifecycle state of the diagnostic workbench run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunLifecycleState {
    /// No run started; waiting in Launcher or exploring loaded files.
    Idle,
    /// Operator is configuring a new run in the Launcher dialog.
    Configuring,
    /// Background diagnostic run is actively executing.
    Running,
    /// Cancellation has been requested; waiting for background task shutdown.
    Cancelling,
    /// Diagnostic run completed cleanly; exploring results.
    Completed,
    /// Diagnostic run completed with partial evidence or warnings.
    Partial,
    /// Diagnostic run failed with an error.
    Failed,
    /// Diagnostic run was cancelled by the operator and cleanup has been confirmed.
    Cancelled,
    /// Cancellation was requested but the task did not stop before the deadline and
    /// had to be force-terminated. Cleanup is not confirmed.
    TerminationEscalated,
}

/// Interactive fields in the Launcher setup modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LauncherField {
    /// Target URL text input.
    TargetUrl,
    /// Execution mode (`DeterministicCheck`, `AgenticInvestigation`, `AutonomousPatrol`).
    Mode,
    /// Provider family (`openai`, `anthropic`, `ollama`).
    Provider,
    /// Model identifier text input.
    Model,
    /// Bounded model discovery for the configured provider.
    DiscoverModels,
    /// Masked session credential input. The buffer never appears in debug output.
    Credential,
    /// Toggle Level 2 Chromium browser collector.
    BrowserToggle,
    /// Toggle Level 2 `axe-core` collector.
    AxeToggle,
    /// Toggle Level 2 Lighthouse collector.
    LighthouseToggle,
    /// Probe the configured provider without starting a run.
    TestConnection,
    /// Start action button.
    StartButton,
}

/// Runtime availability of external diagnostic instruments and AI providers.
#[allow(clippy::struct_excessive_bools)] // One independent probe result per instrument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstrumentAvailability {
    /// Whether a headless Chromium binary was detected.
    pub chromium_available: bool,
    /// Detected Chromium path or status note.
    pub chromium_detail: String,
    /// Whether `axe-core` adapter prerequisites are available.
    pub axe_available: bool,
    /// Whether `lighthouse` CLI was detected.
    pub lighthouse_available: bool,
    /// Whether an LLM provider API key / configuration is available.
    pub llm_configured: bool,
    /// Configured LLM provider and model summary.
    pub llm_detail: String,
}

pub(super) fn which_in_path(candidates: &[&str]) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for candidate in candidates {
            let full = dir.join(candidate);
            if full.is_file() {
                return Some((*candidate).to_owned());
            }
        }
    }
    None
}

/// Launcher dialog state.
///
/// `Debug` is hand-written because `credential_input` holds a secret until it is
/// moved into the session credential store.
#[allow(clippy::struct_excessive_bools)] // Independent launcher toggles and an open flag; overlays may layer.
#[derive(Clone, PartialEq, Eq)]
pub struct LauncherState {
    /// Whether the Launcher modal is currently visible.
    pub open: bool,
    /// Currently focused field.
    pub focused_field: LauncherField,
    /// Editable target URL string.
    pub target_input: String,
    /// Selected diagnostic execution mode.
    pub mode: DiagnosticRunMode,
    /// Selected provider family for agentic runs.
    pub provider: ProviderKind,
    /// Editable model identifier.
    pub model_input: String,
    /// Session credential buffer, zeroized when the run starts or the field is cleared.
    pub credential_input: SessionBuffer,
    /// Result of the most recent connection test.
    pub connection: ConnectionOutcome,
    /// Models advertised by the provider during the last discovery request.
    pub discovered_models: Vec<String>,
    /// Failure message from the last discovery request, if it failed.
    pub discovery_error: Option<String>,
    /// Enable Level 2 Chromium browser collection.
    pub enable_browser: bool,
    /// Enable Level 2 `axe-core` collection.
    pub enable_axe: bool,
    /// Enable Level 2 Lighthouse collection.
    pub enable_lighthouse: bool,
    /// Target validation policy (e.g. `PublicOnly` vs `AllowPrivate`).
    pub policy: TargetPolicy,
    /// Validation error message displayed inside the Launcher if URL parsing fails.
    pub error_message: Option<String>,
}

/// Live and post-run status row for a single specialist in Die Zwergenbrigade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrigadeActivityRow {
    /// Canonical specialist identifier.
    pub dwarf_id: DwarfId,
    /// German display name (`NetzZwerg`, `SicherheitsZwerg`, etc.).
    pub display_name: &'static str,
    /// Domain responsibility summary.
    pub responsibility: &'static str,
    /// Role (`Specialist`, `Synthesis`, `Commander`).
    pub role: DwarfRole,
    /// Required evidence level.
    pub required_evidence: EvidenceLevel,
    /// Current operational status.
    pub status: OperationalStatus,
    /// Total checks evaluated by this specialist.
    pub checks_total: usize,
    /// Checks that passed.
    pub checks_passed: usize,
    /// Checks that failed.
    pub checks_failed: usize,
    /// Checks skipped due to missing Level 2 evidence.
    pub checks_skipped: usize,
    /// Checks that were inconclusive or unavailable.
    pub checks_inconclusive: usize,
    /// Findings raised by this specialist.
    pub findings_count: usize,
    /// Distinguishes deterministic rule evaluation from LLM specialist consultation.
    pub is_agent_activity: bool,
    /// Latest activity description.
    pub current_activity: String,
}

/// Explicit inspection status for a discovered target page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetInspectionState {
    /// Queued or scheduled for inspection.
    Queued,
    /// Currently being collected or analysed.
    Running,
    /// Completed with full scheduled evidence.
    Completed,
    /// Completed with partial or truncated evidence.
    Partial,
    /// Collection failed or target was unreachable.
    Failed,
    /// Skipped due to crawl or execution budget.
    SkippedBudget,
    /// Reused from prior healthy patrol observation via conditional HTTP.
    ReusedUnchanged,
}

/// Application surface row displayed in `3:Targets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSurfaceRow {
    /// Sanitized URL for terminal display.
    pub display_url: String,
    /// Discovery source (`seed`, `crawl`, `sitemap`, `patrol`).
    pub discovery_source: String,
    /// BFS hop depth from seed.
    pub depth: usize,
    /// Inferred page type label.
    pub page_type: String,
    /// HTTP status code, if observed.
    pub http_status: Option<u16>,
    /// Inspection outcome state.
    pub state: TargetInspectionState,
    /// Available evidence levels summary (`Source`, `Source + Rendered`, etc.).
    pub evidence_summary: String,
    /// Findings observed for this page, absent when the page was never analysed.
    pub findings_count: Option<usize>,
}

/// Sort order for the `4:Findings` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingSortOrder {
    /// Highest severity first, then confidence, then rule ID (default).
    SeverityDesc,
    /// Highest confidence first, then severity, then rule ID.
    ConfidenceDesc,
    /// Alphabetical by rule ID.
    RuleIdAsc,
    /// Grouped by owning specialist dwarf.
    SpecialistAsc,
}

/// Active filter criteria for the `4:Findings` table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingFilterState {
    /// Minimum severity threshold (`None` = show all severities).
    pub min_severity: Option<Severity>,
    /// Optional specialist filter.
    pub dwarf: Option<DwarfId>,
    /// Case-insensitive substring query matching rule ID, title, or detail.
    pub search_query: String,
}

/// Sanitized, display-ready finding record in `4:Findings`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingRow {
    /// Stable index in the authoritative findings vector.
    pub index: usize,
    /// Owning specialist dwarf.
    pub dwarf_id: DwarfId,
    /// Rule identifier (`sec.headers.csp`, etc.).
    pub rule_id: String,
    /// Severity level.
    pub severity: Severity,
    /// Epistemic confidence level.
    pub confidence: Confidence,
    /// Highest evidence level backing this finding.
    pub evidence_level: EvidenceLevel,
    /// Affected target URL (sanitized).
    pub target_url: String,
    /// Sanitized finding title.
    pub title: String,
    /// Sanitized diagnostic description.
    pub description: String,
    /// Sanitized remediation guidance.
    pub recommendation: String,
    /// Sanitized evidence references (`source: locator — excerpt`).
    pub evidence_refs: Vec<EvidenceRef>,
    /// Primary evidence category to jump to when the operator presses `Enter` on this finding.
    pub primary_evidence_category: EvidenceCategory,
}

/// Sanitized hypothesis entry displayed in `6:Investigation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HypothesisRow {
    /// Hypothesis identifier (`hyp-1`, etc.).
    pub id: String,
    /// Originating deterministic rule ID.
    pub originating_rule: String,
    /// Whether the originating rule was verified in the deterministic report.
    pub originating_rule_verified: bool,
    /// Proposed diagnostic explanation.
    pub proposed_explanation: String,
    /// Requested follow-up tool.
    pub requested_tool: String,
    /// Current evaluation status (`Proposed`, `Supported`, `Rejected`, `Inconclusive`).
    pub status: HypothesisStatus,
    /// Evidence-backed evaluation summary.
    pub evaluation_summary: Option<String>,
    /// Supporting evidence references.
    pub supporting_evidence: Vec<String>,
    /// Contradictory evidence references.
    pub contradictory_evidence: Vec<String>,
    /// Missing evidence gaps.
    pub missing_evidence: Vec<String>,
}

/// Tool invocation trace row displayed in `6:Investigation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolActivityRow {
    /// Tool identifier.
    pub tool_id: String,
    /// Status (`REQUESTED`, `AUTHORISED`, `REJECTED`, `DONE`, `FAILED`).
    pub status: OperationalStatus,
    /// Summary or rejection reason.
    pub summary: String,
}

/// Navigable relationship node in `7:Topology`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyNodeRow {
    /// Indentation depth (`0` = target root, `1` = page, `2` = linked resource/target).
    pub depth: usize,
    /// Kind label (`PAGE`, `REDIRECT`, `CANONICAL`, `HREFLANG`, `RESOURCE`, `LINK`).
    pub relation_kind: &'static str,
    /// Sanitized display label.
    pub label: String,
    /// Observed status or detail note.
    pub detail: String,
    /// Whether this relationship is directly observed (`true`) or inferred (`false`).
    pub directly_observed: bool,
}

/// Saved report summary row in `8:History`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntryRow {
    /// Entry index in the loaded history vector.
    pub index: usize,
    /// Unix capture timestamp in seconds.
    pub captured_at_unix_secs: u64,
    /// Target URL.
    pub target: String,
    /// HTTP status summary.
    pub http_status: String,
    /// Total findings count.
    pub findings_count: usize,
    /// Critical + High findings count.
    pub high_or_crit_count: usize,
    /// Checks passed / total checks.
    pub checks_summary: String,
    /// Whether rendered block fingerprints are present for offline diffing.
    pub has_rendered_history: bool,
}

/// System and execution health counters in `9:System`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemMetricsState {
    /// Elapsed wall-clock milliseconds for the active or last run.
    pub elapsed_ms: u64,
    /// Number of HTTP requests recorded.
    pub http_requests: usize,
    /// Number of browser sessions recorded.
    pub browser_sessions: usize,
    /// Number of LLM requests / turns used.
    pub llm_turns_used: usize,
    /// Maximum LLM turns permitted by budget.
    pub max_llm_turns: usize,
    /// Number of tool calls used.
    pub tool_calls_used: usize,
    /// Maximum tool calls permitted by budget.
    pub max_tool_calls: usize,
    /// Number of coalesced/dropped progress events on the bounded event channel.
    pub dropped_progress_events: u64,
    /// Number of non-progress events lost to channel backpressure or closure.
    pub dropped_events: u64,
    /// Highest event sequence number observed for the active run.
    pub last_event_sequence: u64,
    /// Number of sequence numbers missing from the active run's event stream.
    pub sequence_gap_events: u64,
    /// Total structured diagnostic events received.
    pub total_events_received: u64,
    /// Active collectors status summary.
    pub collector_statuses: Vec<(CollectorId, OperationalStatus, String)>,
}

/// Authoritative diagnostic artefacts produced by a background run or loaded from disk.
#[derive(Debug, Clone)]
pub struct DiagnosticArtefacts {
    /// Target URL string.
    pub target: String,
    /// Run mode that produced these artefacts.
    pub mode: DiagnosticRunMode,
    /// Collected evidence snapshot (when available from a live run).
    pub snapshot: Option<EvidenceSnapshot>,
    /// Deterministic audit report.
    pub audit_report: Option<AuditReport>,
    /// Agentic investigation report (when `AgenticInvestigation` or escalated `Patrol` ran).
    pub investigation_report: Option<InvestigationReport>,
    /// Patrol report (when `AutonomousPatrol` ran).
    pub patrol_report: Option<PatrolReport>,
    /// Application-wide crawl result (when `ReconnaissanceCrawl` ran).
    pub crawl_summary: Option<crate::discovery::CrawlSummary>,
    /// Historical reports loaded from JSONL history.
    pub history_reports: Vec<AuditReport>,
    /// Regression diff between baseline and current report.
    pub regression_report: Option<RegressionReport>,
    /// Elapsed duration in milliseconds.
    pub elapsed_ms: u64,
}

impl WorkbenchView {
    /// Ordered list of all nine workbench views.
    pub const ALL: [Self; 9] = [
        Self::Overview,
        Self::Brigade,
        Self::Targets,
        Self::Findings,
        Self::Evidence,
        Self::Investigation,
        Self::Topology,
        Self::History,
        Self::System,
    ];

    /// Numeric shortcut (`1`–`9`).
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Overview => 1,
            Self::Brigade => 2,
            Self::Targets => 3,
            Self::Findings => 4,
            Self::Evidence => 5,
            Self::Investigation => 6,
            Self::Topology => 7,
            Self::History => 8,
            Self::System => 9,
        }
    }

    /// Concise tab label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "1:Overview",
            Self::Brigade => "2:Brigade",
            Self::Targets => "3:Targets",
            Self::Findings => "4:Findings",
            Self::Evidence => "5:Evidence",
            Self::Investigation => "6:Investigate",
            Self::Topology => "7:Topology",
            Self::History => "8:History",
            Self::System => "9:System",
        }
    }

    /// Next view in cyclic tab order.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Overview => Self::Brigade,
            Self::Brigade => Self::Targets,
            Self::Targets => Self::Findings,
            Self::Findings => Self::Evidence,
            Self::Evidence => Self::Investigation,
            Self::Investigation => Self::Topology,
            Self::Topology => Self::History,
            Self::History => Self::System,
            Self::System => Self::Overview,
        }
    }

    /// Previous view in cyclic tab order.
    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Overview => Self::System,
            Self::Brigade => Self::Overview,
            Self::Targets => Self::Brigade,
            Self::Findings => Self::Targets,
            Self::Evidence => Self::Findings,
            Self::Investigation => Self::Evidence,
            Self::Topology => Self::Investigation,
            Self::History => Self::Topology,
            Self::System => Self::History,
        }
    }
}

impl EvidenceCategory {
    /// All evidence categories in display order.
    pub const ALL: [Self; 19] = [
        Self::Http,
        Self::Tls,
        Self::RenderedContent,
        Self::SourceRenderedDiff,
        Self::NetworkResources,
        Self::BrowserTimeline,
        Self::RequestChainsAndFailures,
        Self::RuntimeErrors,
        Self::InteractiveAndState,
        Self::VisualGeometryAndAx,
        Self::SecurityAndPrivacy,
        Self::PerformanceAndMedia,
        Self::SeoAndStructuredData,
        Self::ResponsiveAndLinks,
        Self::VisualSwAndTlsCaa,
        Self::Performance,
        Self::Accessibility,
        Self::Lighthouse,
        Self::Axe,
    ];

    /// Concise display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP & Source",
            Self::Tls => "TLS Certificate",
            Self::RenderedContent => "Rendered Blocks",
            Self::SourceRenderedDiff => "Source vs Rendered",
            Self::NetworkResources => "Network & Waterfall",
            Self::BrowserTimeline => "Browser Timeline",
            Self::RequestChainsAndFailures => "Chains & Failures",
            Self::RuntimeErrors => "Runtime Errors",
            Self::InteractiveAndState => "Interactive & State",
            Self::VisualGeometryAndAx => "Geometry & AX Nodes",
            Self::SecurityAndPrivacy => "Security & Privacy",
            Self::PerformanceAndMedia => "Perf Attribution & Media",
            Self::SeoAndStructuredData => "SEO & Structured Data",
            Self::ResponsiveAndLinks => "Responsive & Links",
            Self::VisualSwAndTlsCaa => "Visual, SW & TLS/CAA",
            Self::Performance => "Performance & CPU",
            Self::Accessibility => "Accessibility Tree",
            Self::Lighthouse => "Lighthouse",
            Self::Axe => "axe-core",
        }
    }

    /// Next category in cyclic order.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Http => Self::Tls,
            Self::Tls => Self::RenderedContent,
            Self::RenderedContent => Self::SourceRenderedDiff,
            Self::SourceRenderedDiff => Self::NetworkResources,
            Self::NetworkResources => Self::BrowserTimeline,
            Self::BrowserTimeline => Self::RequestChainsAndFailures,
            Self::RequestChainsAndFailures => Self::RuntimeErrors,
            Self::RuntimeErrors => Self::InteractiveAndState,
            Self::InteractiveAndState => Self::VisualGeometryAndAx,
            Self::VisualGeometryAndAx => Self::SecurityAndPrivacy,
            Self::SecurityAndPrivacy => Self::PerformanceAndMedia,
            Self::PerformanceAndMedia => Self::SeoAndStructuredData,
            Self::SeoAndStructuredData => Self::ResponsiveAndLinks,
            Self::ResponsiveAndLinks => Self::VisualSwAndTlsCaa,
            Self::VisualSwAndTlsCaa => Self::Performance,
            Self::Performance => Self::Accessibility,
            Self::Accessibility => Self::Lighthouse,
            Self::Lighthouse => Self::Axe,
            Self::Axe => Self::Http,
        }
    }

    /// Previous category in cyclic order.
    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Http => Self::Axe,
            Self::Tls => Self::Http,
            Self::RenderedContent => Self::Tls,
            Self::SourceRenderedDiff => Self::RenderedContent,
            Self::NetworkResources => Self::SourceRenderedDiff,
            Self::BrowserTimeline => Self::NetworkResources,
            Self::RequestChainsAndFailures => Self::BrowserTimeline,
            Self::RuntimeErrors => Self::RequestChainsAndFailures,
            Self::InteractiveAndState => Self::RuntimeErrors,
            Self::VisualGeometryAndAx => Self::InteractiveAndState,
            Self::SecurityAndPrivacy => Self::VisualGeometryAndAx,
            Self::PerformanceAndMedia => Self::SecurityAndPrivacy,
            Self::SeoAndStructuredData => Self::PerformanceAndMedia,
            Self::ResponsiveAndLinks => Self::SeoAndStructuredData,
            Self::VisualSwAndTlsCaa => Self::ResponsiveAndLinks,
            Self::Performance => Self::VisualSwAndTlsCaa,
            Self::Accessibility => Self::Performance,
            Self::Lighthouse => Self::Accessibility,
            Self::Axe => Self::Lighthouse,
        }
    }
}

impl RunLifecycleState {
    /// Maps the run lifecycle state to a semantic [`OperationalStatus`].
    #[must_use]
    pub const fn operational_status(self) -> OperationalStatus {
        match self {
            Self::Idle | Self::Configuring => OperationalStatus::Waiting,
            Self::Running | Self::Cancelling => OperationalStatus::Running,
            Self::Completed => OperationalStatus::Done,
            Self::Partial => OperationalStatus::Partial,
            Self::Failed | Self::TerminationEscalated => OperationalStatus::Failed,
            Self::Cancelled => OperationalStatus::Cancelled,
        }
    }
}

impl LauncherField {
    /// Next field in `Tab` order.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::TargetUrl => Self::Mode,
            Self::Mode => Self::Provider,
            Self::Provider => Self::Model,
            Self::Model => Self::DiscoverModels,
            Self::DiscoverModels => Self::Credential,
            Self::Credential => Self::BrowserToggle,
            Self::BrowserToggle => Self::AxeToggle,
            Self::AxeToggle => Self::LighthouseToggle,
            Self::LighthouseToggle => Self::TestConnection,
            Self::TestConnection => Self::StartButton,
            Self::StartButton => Self::TargetUrl,
        }
    }

    /// Previous field in `Shift+Tab` order.
    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::TargetUrl => Self::StartButton,
            Self::Mode => Self::TargetUrl,
            Self::Provider => Self::Mode,
            Self::Model => Self::Provider,
            Self::Credential => Self::DiscoverModels,
            Self::DiscoverModels => Self::Model,
            Self::BrowserToggle => Self::Credential,
            Self::AxeToggle => Self::BrowserToggle,
            Self::LighthouseToggle => Self::AxeToggle,
            Self::TestConnection => Self::LighthouseToggle,
            Self::StartButton => Self::TestConnection,
        }
    }

    /// Whether this field accepts typed text.
    #[must_use]
    pub const fn is_text_field(self) -> bool {
        matches!(self, Self::TargetUrl | Self::Model | Self::Credential)
    }
}

impl Default for InstrumentAvailability {
    fn default() -> Self {
        Self::detect()
    }
}

impl InstrumentAvailability {
    /// Probes actual runtime environment variables and standard binary paths without running a browser.
    #[must_use]
    pub fn detect() -> Self {
        let chromium_env = std::env::var("NZW_CHROMIUM_BIN").ok();
        let default_mac_chrome =
            std::path::Path::new("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
                .exists();
        let chromium_in_path = which_in_path(&["chromium", "chromium-browser", "google-chrome"]);
        let (chromium_available, chromium_detail) = if let Some(bin) = chromium_env {
            (true, sanitize_line(&bin, 64))
        } else if let Some(bin) = chromium_in_path {
            (true, bin)
        } else if default_mac_chrome {
            (true, "Google Chrome (macOS)".to_owned())
        } else {
            (false, "Not detected".to_owned())
        };

        let node_available = which_in_path(&["node"]).is_some();
        let axe_available = chromium_available && node_available;
        let lighthouse_available = which_in_path(&["lighthouse"]).is_some();

        let llm_key_present = [
            "OPENCODE_API_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "OPENROUTER_API_KEY",
        ]
        .iter()
        .any(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()));

        let llm_detail = if llm_key_present {
            "API key configured".to_owned()
        } else {
            "No API key (deterministic mode ready)".to_owned()
        };

        Self {
            chromium_available,
            chromium_detail,
            axe_available,
            lighthouse_available,
            llm_configured: llm_key_present,
            llm_detail,
        }
    }
}

impl Default for LauncherState {
    fn default() -> Self {
        Self {
            open: true,
            focused_field: LauncherField::TargetUrl,
            target_input: String::from("https://example.org"),
            mode: DiagnosticRunMode::DeterministicCheck,
            provider: ProviderKind::OpenAi,
            model_input: String::new(),
            credential_input: SessionBuffer::new(),
            connection: ConnectionOutcome::NotTested,
            discovered_models: Vec::new(),
            discovery_error: None,
            enable_browser: false,
            enable_axe: false,
            enable_lighthouse: false,
            policy: TargetPolicy::PublicOnly,
            error_message: None,
        }
    }
}

impl std::fmt::Debug for LauncherState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LauncherState")
            .field("open", &self.open)
            .field("focused_field", &self.focused_field)
            .field("target_input", &self.target_input)
            .field("mode", &self.mode)
            .field("provider", &self.provider)
            .field("model_input", &self.model_input)
            .field(
                "discovered_models",
                &format_args!("{} advertised", self.discovered_models.len()),
            )
            .field("discovery_error", &self.discovery_error)
            .field("credential_input", &self.credential_input.masked())
            .field("connection", &self.connection)
            .field("enable_browser", &self.enable_browser)
            .field("enable_axe", &self.enable_axe)
            .field("enable_lighthouse", &self.enable_lighthouse)
            .field("policy", &self.policy)
            .field("error_message", &self.error_message)
            .finish()
    }
}

impl BrigadeActivityRow {
    /// Creates the initial brigade inventory from [`ZWERGENBRIGADE`].
    #[must_use]
    pub fn initial_brigade() -> Vec<Self> {
        ZWERGENBRIGADE
            .iter()
            .map(|profile| Self {
                dwarf_id: profile.id,
                display_name: profile.display_name,
                responsibility: profile.responsibility,
                role: profile.role,
                required_evidence: profile.required_evidence,
                status: OperationalStatus::Waiting,
                checks_total: 0,
                checks_passed: 0,
                checks_failed: 0,
                checks_skipped: 0,
                checks_inconclusive: 0,
                findings_count: 0,
                is_agent_activity: false,
                current_activity: String::from("Idle"),
            })
            .collect()
    }
}

impl TargetInspectionState {
    /// Maps to a semantic [`OperationalStatus`].
    #[must_use]
    pub const fn operational_status(self) -> OperationalStatus {
        match self {
            Self::Queued => OperationalStatus::Queued,
            Self::Running => OperationalStatus::Running,
            Self::Completed | Self::ReusedUnchanged => OperationalStatus::Done,
            Self::Partial => OperationalStatus::Partial,
            Self::Failed => OperationalStatus::Failed,
            Self::SkippedBudget => OperationalStatus::Skipped,
        }
    }

    /// Short uppercase table token.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Queued => "QUEUED",
            Self::Running => "RUN",
            Self::Completed => "DONE",
            Self::Partial => "PARTIAL",
            Self::Failed => "FAIL",
            Self::SkippedBudget => "BUDGET",
            Self::ReusedUnchanged => "REUSED",
        }
    }
}

impl FindingSortOrder {
    /// Cycles to the next deterministic sort order.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::SeverityDesc => Self::ConfidenceDesc,
            Self::ConfidenceDesc => Self::RuleIdAsc,
            Self::RuleIdAsc => Self::SpecialistAsc,
            Self::SpecialistAsc => Self::SeverityDesc,
        }
    }

    /// Human-readable sort label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SeverityDesc => "Severity (High -> Info)",
            Self::ConfidenceDesc => "Confidence (High -> Low)",
            Self::RuleIdAsc => "Rule ID (A -> Z)",
            Self::SpecialistAsc => "Specialist Dwarf",
        }
    }
}

impl FindingFilterState {
    /// Cycles the minimum severity filter (`All` -> `Critical` -> `High` -> `Medium` -> `Low` -> `All`).
    pub fn cycle_severity(&mut self) {
        self.min_severity = match self.min_severity {
            None => Some(Severity::Critical),
            Some(Severity::Critical) => Some(Severity::High),
            Some(Severity::High) => Some(Severity::Medium),
            Some(Severity::Medium) => Some(Severity::Low),
            Some(Severity::Low | Severity::Info) => None,
        };
    }

    /// Human-readable severity filter label.
    #[must_use]
    pub const fn severity_label(&self) -> &'static str {
        match self.min_severity {
            None => "All Severities",
            Some(Severity::Critical) => "Critical only",
            Some(Severity::High) => "High+",
            Some(Severity::Medium) => "Medium+",
            Some(Severity::Low) => "Low+",
            Some(Severity::Info) => "Info+",
        }
    }

    /// Cycles the specialist filter (`All` -> each specialist in `ZWERGENBRIGADE` -> `All`).
    pub fn cycle_dwarf(&mut self) {
        let brigade = crate::brigade::ZWERGENBRIGADE;
        self.dwarf = match self.dwarf {
            None => brigade.first().map(|p| p.id),
            Some(current) => {
                let pos = brigade.iter().position(|p| p.id == current);
                pos.and_then(|i| brigade.get(i + 1).map(|p| p.id))
            }
        };
    }

    /// Human-readable specialist filter label.
    #[must_use]
    pub fn dwarf_label(&self) -> &'static str {
        match self.dwarf {
            None => "All Dwarves",
            Some(d) => d.display_name(),
        }
    }
}
