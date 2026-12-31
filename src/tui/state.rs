//! Authoritative presentation state for Zwergenleitstand.
//!
//! Keeps collected diagnostic artefacts (`AuditReport`, `EvidenceSnapshot`,
//! `InvestigationReport`, `PatrolReport`, and `RegressionReport`) separate from
//! transient view state (selections, filters, scroll positions, and active
//! dialogs) so rendering remains pure, fast, and deterministic.

mod approvals;
mod rows;
mod runs;
mod types;

use crate::analysis::AuditReport;
use crate::brigade::DwarfId;
use crate::config::AppConfig;
use crate::credentials::SessionCredentialStore;
use crate::discovery::{DiscoveredPage, PageCrawlStatus};
use crate::domain::{CollectorOutcome, EvidenceLevel, EvidenceRef, EvidenceSnapshot, Severity};
use crate::events::{CollectorId, DiagnosticRunMode};
use crate::investigation::DiagnosticHypothesis;
use crate::patrol::PatrolReport;
use crate::persistence::RegressionReport;
use crate::tui::sanitize::{sanitize_line, sanitize_multiline, sanitize_url_for_display};
use crate::tui::theme::{GlyphSet, OperationalStatus, Theme, ThemeMode};
use std::collections::VecDeque;
use std::path::PathBuf;

pub use self::approvals::{ApprovalQueueState, IntentControlRow, IntentSteeringOp};
pub use self::rows::format_rendered_diff_summary;
use self::rows::{
    append_graph_finding_rows, build_systemic_finding_rows, evidence_category_for, finding_to_row,
    outcome_status, outcome_summary, sanitize_excerpt,
};
pub use self::runs::{Read, RunBrowse, RunsLevel, RunsState};
pub use self::types::BrigadeActivityRow;
pub use self::types::DiagnosticArtefacts;
pub use self::types::EvidenceCategory;
pub use self::types::FindingFilterState;
pub use self::types::FindingRow;
pub use self::types::FindingSortOrder;
pub use self::types::HistoryEntryRow;
pub use self::types::HypothesisRow;
pub use self::types::InstrumentAvailability;
pub use self::types::LauncherField;
pub use self::types::LauncherState;
pub use self::types::MAX_RECENT_EVENTS;
pub use self::types::RunLifecycleState;
pub use self::types::SystemMetricsState;
pub use self::types::TargetInspectionState;
pub use self::types::TargetSurfaceRow;
pub use self::types::ToolActivityRow;
pub use self::types::TopologyNodeRow;
pub use self::types::WorkbenchView;
pub use self::types::operational_status;

impl From<&DiagnosticHypothesis> for HypothesisRow {
    fn from(h: &DiagnosticHypothesis) -> Self {
        Self {
            id: sanitize_line(&h.id, 32),
            originating_rule: sanitize_line(h.originating_rule.as_str(), 96),
            originating_rule_verified: h.originating_rule_verified,
            proposed_explanation: sanitize_multiline(&h.proposed_explanation, 240),
            requested_tool: sanitize_line(&h.requested_tool, 64),
            status: h.status,
            evaluation_summary: h
                .evaluation_summary
                .as_deref()
                .map(|s| sanitize_multiline(s, 240)),
            supporting_evidence: h
                .supporting_evidence
                .iter()
                .map(|r| sanitize_line(&format!("{:?}: {}", r.source, r.detail), 120))
                .collect(),
            contradictory_evidence: h
                .contradictory_evidence
                .iter()
                .map(|r| sanitize_line(&format!("{:?}: {}", r.source, r.detail), 120))
                .collect(),
            missing_evidence: h
                .missing_evidence
                .iter()
                .map(|m| sanitize_line(m, 120))
                .collect(),
        }
    }
}

/// Complete application state owned by the Zwergenleitstand TUI loop.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Overlay and quit flags can be set independently; overlays layer on the main view"
)]
pub struct AppState {
    /// Currently active workbench view (`1`–`9`).
    pub active_view: WorkbenchView,
    /// Current run lifecycle state.
    pub lifecycle: RunLifecycleState,
    /// Active run identifier, if a run has started.
    pub active_run_id: Option<String>,
    /// Target URL being inspected.
    pub target_url: String,
    /// Active diagnostic mode.
    pub run_mode: DiagnosticRunMode,
    /// Launcher modal state.
    pub launcher: LauncherState,
    /// Session-scoped provider credentials. Never serialised and never rendered.
    pub credentials: SessionCredentialStore,
    /// Resolved configuration for the current session, when one could be loaded.
    pub config: Option<AppConfig>,
    /// Human-readable description of where the configuration came from.
    pub config_source: Option<String>,
    /// Whether the Mission Review overlay is open.
    pub review_open: bool,
    /// Whether the Executive Domain Brief overlay is open on `1:Overview`.
    pub overview_brief_open: bool,
    /// Detected runtime instrument availability.
    pub instruments: InstrumentAvailability,
    /// Visual theme and glyph configuration.
    pub theme: Theme,
    /// Whether the Help overlay (`?`) is currently open.
    pub help_open: bool,
    /// Whether the bottom search/filter input bar (`/`) is currently focused.
    pub search_focused: bool,
    /// Terminal width in columns.
    pub terminal_width: u16,
    /// Terminal height in rows.
    pub terminal_height: u16,
    /// Status banner message in the footer.
    pub status_message: String,
    /// Optional default output path for saving reports (`w`).
    pub output_path: Option<PathBuf>,

    /// Die Zwergenbrigade rows (`2:Brigade`).
    pub brigade_rows: Vec<BrigadeActivityRow>,
    /// Selected row index in `2:Brigade`.
    pub selected_brigade_index: usize,

    /// Application surface rows (`3:Targets`).
    pub target_rows: Vec<TargetSurfaceRow>,
    /// Selected row index in `3:Targets`.
    pub selected_target_index: usize,

    /// Whether the operator has already pressed `q` once during an active run to confirm quitting.
    pub quit_armed: bool,
    /// Authoritative sanitized findings (`4:Findings`).
    pub findings: Vec<FindingRow>,
    /// Indices into `findings` matching the current filter and sort order.
    pub visible_finding_indices: Vec<usize>,
    /// Selected position inside `visible_finding_indices`.
    pub selected_finding_pos: usize,
    /// Vertical scroll offset for the `FINDING DETAILS` pane.
    pub finding_detail_scroll: u16,
    /// Active finding filter criteria.
    pub finding_filter: FindingFilterState,
    /// Active finding sort order.
    pub finding_sort: FindingSortOrder,

    /// Selected evidence category in `5:Evidence`.
    pub evidence_category: EvidenceCategory,
    /// Pagination offset (in items) within the active evidence category.
    pub evidence_offset: usize,
    /// Selected row within the current evidence page.
    pub selected_evidence_row: usize,

    /// Hypotheses displayed in `6:Investigation`.
    pub hypotheses: Vec<HypothesisRow>,
    /// Selected hypothesis index in `6:Investigation`.
    pub selected_hypothesis_index: usize,
    /// Specialist contributions displayed in `6:Investigation`.
    pub specialist_notes: Vec<(DwarfId, String, String)>,
    /// Tool execution trace displayed in `6:Investigation`.
    pub tool_trace: Vec<ToolActivityRow>,
    /// Final investigation conclusion, if available.
    pub investigation_conclusion: Option<String>,
    /// Interactive Level 3 operator approvals, audit log and intent steering state (ADR 0056).
    pub approvals: ApprovalQueueState,

    /// Topology relationship rows in `7:Topology`.
    pub topology_rows: Vec<TopologyNodeRow>,
    /// Selected row index in `7:Topology`.
    pub selected_topology_index: usize,
    /// Ranked coverage gaps, auth boundaries and blast-radius metrics projected from `AssetGraph`.
    pub topology_risk: Option<nzw_contracts::workbench::TopologyRiskSummaryView>,

    /// Historical audit rows in `8:History`.
    pub history_rows: Vec<HistoryEntryRow>,
    /// Selected row index in `8:History`.
    pub selected_history_index: usize,
    /// Active regression comparison report in `8:History`.
    pub regression: Option<RegressionReport>,

    /// System and budget telemetry in `9:System`.
    pub system_metrics: SystemMetricsState,
    /// Rolling ring buffer of recent activity lines (`timestamp + summary`).
    pub recent_activity: VecDeque<String>,

    /// Authoritative captured evidence snapshot (never cloned per frame).
    pub snapshot: Option<EvidenceSnapshot>,
    /// Authoritative deterministic audit report.
    pub audit_report: Option<AuditReport>,
    /// Authoritative application-wide reconnaissance result, when a crawl ran.
    pub crawl_summary: Option<crate::discovery::CrawlSummary>,
    /// Directory holding the persisted application-wide evidence store.
    pub evidence_dir: PathBuf,
    /// The Runs view: audited sites, their saved runs and the findings of one run.
    pub runs: RunsState,
    /// Page bound applied to reconnaissance crawls launched from the workbench.
    pub crawl_max_pages: usize,
    /// Link-following depth bound applied to reconnaissance crawls.
    pub crawl_max_depth: usize,
    /// Authoritative loaded history reports for offline comparison.
    pub history_reports: Vec<AuditReport>,
    /// Whether the operator has requested exit.
    pub should_quit: bool,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new(ThemeMode::detect_from_env(), GlyphSet::detect_from_env())
    }
}

/// Honest automated signal status for a WCAG 2.1 AA / EN 301 549 (EAA) criterion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EaaSignalStatus {
    /// One or more automated findings mapped to this criterion.
    AutomatedFailure(usize),
    /// Automated accessibility checks ran without failures in this criterion (not legal proof).
    NoAutomatedFailures,
    /// Automated checks were skipped/unavailable or manual audit is required.
    ManualOrUnverified,
}

/// Single WCAG 2.1 AA / EN 301 549 technical criterion summarised for the dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EaaWcagSignal {
    /// WCAG success criterion identifier (for example `SC 1.1.1`).
    pub criterion: &'static str,
    /// Short human-readable title.
    pub title: &'static str,
    /// Honest automated observation status.
    pub status: EaaSignalStatus,
}

impl AppState {
    /// Initialises a clean workbench state with the detected theme and brigade registry.
    #[must_use]
    pub fn new(theme_mode: ThemeMode, glyphs: GlyphSet) -> Self {
        Self {
            active_view: WorkbenchView::Overview,
            lifecycle: RunLifecycleState::Configuring,
            active_run_id: None,
            target_url: String::from("https://example.org"),
            run_mode: DiagnosticRunMode::DeterministicCheck,
            launcher: LauncherState::default(),
            credentials: SessionCredentialStore::new(),
            config: None,
            config_source: None,
            review_open: false,
            overview_brief_open: false,
            instruments: InstrumentAvailability::detect(),
            theme: Theme::new(theme_mode, glyphs),
            help_open: false,
            quit_armed: false,
            search_focused: false,
            terminal_width: 120,
            terminal_height: 40,
            status_message: String::from(
                "Ready. Configure target in Launcher or press ? for keyboard help.",
            ),
            output_path: None,
            brigade_rows: BrigadeActivityRow::initial_brigade(),
            selected_brigade_index: 0,
            target_rows: Vec::new(),
            selected_target_index: 0,
            findings: Vec::new(),
            visible_finding_indices: Vec::new(),
            selected_finding_pos: 0,
            finding_detail_scroll: 0,
            finding_filter: FindingFilterState::default(),
            finding_sort: FindingSortOrder::SeverityDesc,
            evidence_category: EvidenceCategory::Http,
            evidence_offset: 0,
            selected_evidence_row: 0,
            hypotheses: Vec::new(),
            selected_hypothesis_index: 0,
            specialist_notes: Vec::new(),
            tool_trace: Vec::new(),
            investigation_conclusion: None,
            approvals: ApprovalQueueState::default(),
            topology_rows: Vec::new(),
            selected_topology_index: 0,
            topology_risk: None,
            history_rows: Vec::new(),
            selected_history_index: 0,
            regression: None,
            system_metrics: SystemMetricsState {
                collector_statuses: initial_collector_statuses(),
                ..SystemMetricsState::default()
            },
            recent_activity: VecDeque::with_capacity(MAX_RECENT_EVENTS),
            snapshot: None,
            audit_report: None,
            crawl_summary: None,
            evidence_dir: PathBuf::from(".nzw/evidence"),
            runs: RunsState::default(),
            crawl_max_pages: 50,
            crawl_max_depth: 2,
            history_reports: Vec::new(),
            should_quit: false,
        }
    }

    /// Appends a sanitized activity entry to the bounded recent activity buffer.
    pub fn push_activity(&mut self, message: &str) {
        if self.recent_activity.len() >= MAX_RECENT_EVENTS {
            self.recent_activity.pop_front();
        }
        let secs = self.system_metrics.elapsed_ms / 1000;
        let mins = secs / 60;
        let rem_secs = secs % 60;
        let clean = sanitize_line(message, 140);
        self.recent_activity
            .push_back(format!("{mins:02}:{rem_secs:02}  {clean}"));
    }

    /// Returns the measured Lighthouse performance score (`0..=100`), when captured.
    #[must_use]
    pub fn lighthouse_performance_score(&self) -> Option<u8> {
        let snap = self.snapshot.as_ref()?;
        match &snap.lighthouse {
            crate::domain::CollectorOutcome::Captured { data }
            | crate::domain::CollectorOutcome::Partial { data, .. } => data.performance_score,
            crate::domain::CollectorOutcome::Failed { .. }
            | crate::domain::CollectorOutcome::Unavailable { .. }
            | crate::domain::CollectorOutcome::Skipped { .. } => None,
        }
    }

    /// Summarises automated WCAG 2.1 AA / EN 301 549 (EAA) technical signals.
    /// Clears all run-specific artefacts, rows and metrics before launching a new run so
    /// Overview, Evidence and exports never leak stale state from a previous target.
    pub(crate) fn reset_for_new_run(&mut self) {
        self.active_run_id = None;
        self.brigade_rows = BrigadeActivityRow::initial_brigade();
        self.selected_brigade_index = 0;
        self.target_rows.clear();
        self.selected_target_index = 0;
        self.findings.clear();
        self.visible_finding_indices.clear();
        self.selected_finding_pos = 0;
        self.finding_detail_scroll = 0;
        self.evidence_offset = 0;
        self.selected_evidence_row = 0;
        self.hypotheses.clear();
        self.selected_hypothesis_index = 0;
        self.specialist_notes.clear();
        self.tool_trace.clear();
        self.investigation_conclusion = None;
        self.approvals = ApprovalQueueState::default();
        self.topology_rows.clear();
        self.selected_topology_index = 0;
        self.topology_risk = None;
        self.recent_activity.clear();
        self.snapshot = None;
        self.audit_report = None;
        self.crawl_summary = None;
        self.regression = None;
        self.system_metrics = SystemMetricsState {
            collector_statuses: initial_collector_statuses(),
            ..SystemMetricsState::default()
        };
    }

    /// Computes honest automated WCAG 2.1 AA / EN 301 549 signals for the dashboard.
    ///
    /// Automated checks never establish legal compliance; criteria without failures
    /// are explicitly labelled `NoAutomatedFailures` rather than compliant, and only
    /// when a matching accessibility rule actually ran against captured evidence.
    #[must_use]
    pub fn eaa_wcag_signals(&self) -> Vec<EaaWcagSignal> {
        let a11y_checks = self.audit_report.as_ref().and_then(|report| {
            report
                .analysers
                .iter()
                .find(|a| a.dwarf_id == DwarfId::Zugaenglichkeits)
                .map(|a| a.checks.as_slice())
        });

        let criteria: &[(&'static str, &'static str, &[&str])] = &[
            (
                "SC 1.1.1",
                "Non-text Content",
                &["alt", "img", "image-alt", "caption"],
            ),
            (
                "SC 1.4.3",
                "Contrast (Min)",
                &["contrast", "color-contrast"],
            ),
            (
                "SC 2.1.1",
                "Keyboard & Focus",
                &["keyboard", "focus", "tabindex"],
            ),
            ("SC 2.4.2", "Page Titled", &["title"]),
            ("SC 3.1.1", "Language of Page", &["lang", "language"]),
            (
                "SC 4.1.2",
                "Name, Role, Value",
                &["aria", "label", "button", "name", "role"],
            ),
        ];

        criteria
            .iter()
            .map(|&(criterion, title, keywords)| {
                let failure_count = self
                    .findings
                    .iter()
                    .filter(|f| f.dwarf_id == DwarfId::Zugaenglichkeits)
                    .filter(|f| {
                        let rule_lower = f.rule_id.to_ascii_lowercase();
                        let title_lower = f.title.to_ascii_lowercase();
                        keywords
                            .iter()
                            .any(|kw| rule_lower.contains(kw) || title_lower.contains(kw))
                    })
                    .count();
                let evaluated_for_criterion = a11y_checks.is_some_and(|checks| {
                    checks.iter().any(|check| {
                        let (rule_id, ran) = match check {
                            crate::domain::CheckStatus::Passed { rule_id, .. }
                            | crate::domain::CheckStatus::Failed { rule_id, .. } => (rule_id, true),
                            crate::domain::CheckStatus::Skipped { rule_id, .. }
                            | crate::domain::CheckStatus::Unavailable { rule_id, .. } => {
                                (rule_id, false)
                            }
                        };
                        if !ran {
                            return false;
                        }
                        let rule_lower = rule_id.as_str().to_ascii_lowercase();
                        keywords.iter().any(|kw| rule_lower.contains(kw))
                    })
                });
                let status = if failure_count > 0 {
                    EaaSignalStatus::AutomatedFailure(failure_count)
                } else if evaluated_for_criterion {
                    EaaSignalStatus::NoAutomatedFailures
                } else {
                    EaaSignalStatus::ManualOrUnverified
                };
                EaaWcagSignal {
                    criterion,
                    title,
                    status,
                }
            })
            .collect()
    }

    /// Recomputes `visible_finding_indices` according to `finding_filter` and `finding_sort`,
    /// preserving the currently selected finding when it remains visible.
    pub fn refresh_visible_findings(&mut self) {
        let previous_finding_idx = self
            .visible_finding_indices
            .get(self.selected_finding_pos)
            .copied();

        let query_lower = self.finding_filter.search_query.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> = self
            .findings
            .iter()
            .filter(|f| {
                if let Some(min_sev) = self.finding_filter.min_severity
                    && f.severity > min_sev
                {
                    return false;
                }
                if let Some(dwarf) = self.finding_filter.dwarf
                    && f.dwarf_id != dwarf
                {
                    return false;
                }
                if !query_lower.is_empty() {
                    let matches = f.rule_id.to_ascii_lowercase().contains(&query_lower)
                        || f.title.to_ascii_lowercase().contains(&query_lower)
                        || f.description.to_ascii_lowercase().contains(&query_lower);
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .map(|f| f.index)
            .collect();

        indices.sort_by(|&a, &b| {
            let fa = &self.findings[a];
            let fb = &self.findings[b];
            match self.finding_sort {
                FindingSortOrder::SeverityDesc => fb
                    .severity
                    .cmp(&fa.severity)
                    .then_with(|| fb.confidence.cmp(&fa.confidence))
                    .then_with(|| fa.rule_id.cmp(&fb.rule_id))
                    .then_with(|| fa.index.cmp(&fb.index)),
                FindingSortOrder::ConfidenceDesc => fb
                    .confidence
                    .cmp(&fa.confidence)
                    .then_with(|| fb.severity.cmp(&fa.severity))
                    .then_with(|| fa.rule_id.cmp(&fb.rule_id))
                    .then_with(|| fa.index.cmp(&fb.index)),
                FindingSortOrder::RuleIdAsc => fa
                    .rule_id
                    .cmp(&fb.rule_id)
                    .then_with(|| fb.severity.cmp(&fa.severity))
                    .then_with(|| fa.index.cmp(&fb.index)),
                FindingSortOrder::SpecialistAsc => fa
                    .dwarf_id
                    .display_name()
                    .cmp(fb.dwarf_id.display_name())
                    .then_with(|| fb.severity.cmp(&fa.severity))
                    .then_with(|| fa.rule_id.cmp(&fb.rule_id))
                    .then_with(|| fa.index.cmp(&fb.index)),
            }
        });

        self.visible_finding_indices = indices;
        if let Some(prev) = previous_finding_idx
            && let Some(pos) = self.visible_finding_indices.iter().position(|&i| i == prev)
        {
            self.selected_finding_pos = pos;
        } else if self.selected_finding_pos >= self.visible_finding_indices.len() {
            self.selected_finding_pos = self.visible_finding_indices.len().saturating_sub(1);
            self.finding_detail_scroll = 0;
        }
    }

    /// Computes a concise, honest quality verdict and rationale for `1:Overview`.
    #[must_use]
    pub fn quality_verdict_summary(&self) -> (&'static str, String) {
        if self.lifecycle == RunLifecycleState::Failed {
            return (
                "ERROR",
                "Run failed before producing an authoritative assessment.".to_owned(),
            );
        }
        if matches!(
            self.lifecycle,
            RunLifecycleState::Cancelled
                | RunLifecycleState::Cancelling
                | RunLifecycleState::TerminationEscalated
        ) {
            return (
                "CANCEL",
                "Run was cancelled or terminated before completing.".to_owned(),
            );
        }

        if let Some(report) = &self.audit_report {
            let assessment = crate::analysis::assessment::assess_audit_report(report);
            let detail = if !assessment.blockers.is_empty() {
                assessment.blockers.join("; ")
            } else if !assessment.limitations.is_empty() {
                assessment.limitations[0].clone()
            } else {
                "Evaluated checks within scope passed.".to_owned()
            };
            return (assessment.overall_verdict.badge(), detail);
        }

        if let Some(crawl) = &self.crawl_summary {
            let assessment = crate::analysis::assessment::assess_crawl_summary(crawl);
            let detail = if !assessment.blockers.is_empty() {
                assessment.blockers.join("; ")
            } else if !assessment.limitations.is_empty() {
                assessment.limitations[0].clone()
            } else {
                "Evaluated crawl checks within scope passed.".to_owned()
            };
            return (assessment.overall_verdict.badge(), detail);
        }

        if self.findings.is_empty() && self.target_rows.is_empty() {
            return ("NOT RUN", "No inspection has been executed yet.".to_owned());
        }

        let failed_targets = self
            .target_rows
            .iter()
            .filter(|r| r.state == TargetInspectionState::Failed)
            .count();
        if failed_targets > 0 {
            return (
                "ERROR",
                format!("{failed_targets} target(s) failed; cannot assert pass."),
            );
        }

        let crit_high = self
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::High)
            .count();
        if crit_high > 0 {
            return (
                "FAIL",
                format!("{crit_high} critical/high finding(s) observed within scope."),
            );
        }

        let unverified: usize = self
            .brigade_rows
            .iter()
            .map(|b| b.checks_skipped + b.checks_inconclusive)
            .sum();
        if unverified > 0 {
            return (
                "INSUFF",
                format!("{unverified} check(s) skipped/inconclusive; cannot assert pass."),
            );
        }

        let pending_targets = self
            .target_rows
            .iter()
            .filter(|r| {
                matches!(
                    r.state,
                    TargetInspectionState::Queued | TargetInspectionState::SkippedBudget
                )
            })
            .count();
        if pending_targets > 0 {
            return (
                "INSUFF",
                format!("{pending_targets} target(s) queued or deferred; cannot assert pass."),
            );
        }

        (
            "INSUFF",
            "No authoritative assessment report available; cannot assert pass.".to_owned(),
        )
    }

    /// Returns the currently selected [`FindingRow`], if any.
    #[must_use]
    pub fn selected_finding(&self) -> Option<&FindingRow> {
        let idx = *self
            .visible_finding_indices
            .get(self.selected_finding_pos)?;
        self.findings.get(idx)
    }

    /// Populates the workbench state from completed or offline [`DiagnosticArtefacts`].
    pub fn ingest_artefacts(&mut self, artefacts: DiagnosticArtefacts) {
        self.target_url = sanitize_url_for_display(&artefacts.target, 120);
        self.run_mode = artefacts.mode;
        self.system_metrics.elapsed_ms = artefacts.elapsed_ms;
        self.launcher.open = false;

        if let Some(snapshot) = artefacts.snapshot {
            self.update_collectors_from_snapshot(&snapshot);
            self.build_topology_from_snapshot(&snapshot);
            self.snapshot = Some(snapshot);
        }

        if let Some(ref inv) = artefacts.investigation_report {
            self.hypotheses = inv.hypotheses.iter().map(HypothesisRow::from).collect();
            self.selected_hypothesis_index = 0;
            self.specialist_notes = inv
                .specialists
                .iter()
                .map(|s| {
                    (
                        s.dwarf_id,
                        sanitize_line(&s.focus, 96),
                        sanitize_multiline(&s.observations.join("; "), 220),
                    )
                })
                .collect();
            self.tool_trace = inv
                .tool_trace
                .iter()
                .map(|t| ToolActivityRow {
                    tool_id: sanitize_line(&t.tool_id, 64),
                    status: if !t.authorised {
                        OperationalStatus::Blocked
                    } else if t.succeeded {
                        OperationalStatus::Done
                    } else {
                        OperationalStatus::Failed
                    },
                    summary: sanitize_line(&t.summary, 120),
                })
                .collect();
            self.investigation_conclusion = Some(sanitize_multiline(&inv.conclusion, 360));
            self.approvals.sync_from_report(inv);
            self.system_metrics.llm_turns_used = inv.ledger.llm_turns_used;
            self.system_metrics.max_llm_turns = inv.ledger.budget.max_llm_turns;
            self.system_metrics.tool_calls_used = inv.ledger.tool_calls_used;
            self.system_metrics.max_tool_calls = inv.ledger.budget.max_tool_calls;

            if !inv.discovered_pages.is_empty() {
                self.populate_targets_from_discovered(&inv.discovered_pages);
            }
        }

        if let Some(ref patrol) = artefacts.patrol_report {
            self.system_metrics.http_requests = patrol.resource_ledger.http_requests;
            self.system_metrics.browser_sessions = patrol.resource_ledger.browser_sessions;
            self.system_metrics.llm_turns_used = patrol.resource_ledger.llm_requests;
            self.populate_targets_from_patrol(patrol);
            if self.regression.is_none() {
                self.regression.clone_from(&patrol.regression);
            }
        }

        if let Some(report) = artefacts.audit_report {
            self.populate_from_audit_report(&report);
            self.audit_report = Some(report);
        }

        if let Some(crawl) = artefacts.crawl_summary {
            self.system_metrics.http_requests = self
                .system_metrics
                .http_requests
                .saturating_add(crawl.coverage.fetched_urls);
            self.populate_targets_from_crawl(&crawl);
            if self.audit_report.is_none() {
                self.populate_findings_from_crawl(&crawl);
            }
            if self.topology_rows.is_empty() {
                self.build_topology_from_crawl(&crawl);
            }
            self.crawl_summary = Some(crawl);
        }

        if !artefacts.history_reports.is_empty() {
            self.populate_history(artefacts.history_reports);
        }

        if let Some(reg) = artefacts.regression_report {
            self.regression = Some(reg);
        }

        let degraded = self
            .system_metrics
            .collector_statuses
            .iter()
            .any(|(_, st, _)| matches!(st, OperationalStatus::Partial | OperationalStatus::Failed));
        self.lifecycle = self
            .lifecycle
            .on(crate::run_lifecycle::LifecycleEvent::Finished { degraded });
    }

    fn update_collectors_from_snapshot(&mut self, snapshot: &EvidenceSnapshot) {
        self.system_metrics.collector_statuses = vec![
            (
                CollectorId::Http,
                outcome_status(&snapshot.http),
                outcome_summary(&snapshot.http),
            ),
            (
                CollectorId::Tls,
                outcome_status(&snapshot.tls),
                outcome_summary(&snapshot.tls),
            ),
            (
                CollectorId::Browser,
                outcome_status(&snapshot.browser),
                outcome_summary(&snapshot.browser),
            ),
            (
                CollectorId::Axe,
                outcome_status(&snapshot.axe),
                outcome_summary(&snapshot.axe),
            ),
            (
                CollectorId::Lighthouse,
                outcome_status(&snapshot.lighthouse),
                outcome_summary(&snapshot.lighthouse),
            ),
        ];
        if matches!(
            snapshot.http,
            CollectorOutcome::Captured { .. } | CollectorOutcome::Partial { .. }
        ) {
            self.system_metrics.http_requests = self.system_metrics.http_requests.max(1);
        }
        if matches!(
            snapshot.browser,
            CollectorOutcome::Captured { .. } | CollectorOutcome::Partial { .. }
        ) {
            self.system_metrics.browser_sessions = self.system_metrics.browser_sessions.max(1);
        }
    }

    fn populate_from_audit_report(&mut self, report: &AuditReport) {
        let display_target = sanitize_url_for_display(report.target.as_str(), 120);
        self.target_url.clone_from(&display_target);

        // Update Brigade rows from analyser results.
        for row in &mut self.brigade_rows {
            if let Some(analyser) = report.analysers.iter().find(|a| a.dwarf_id == row.dwarf_id) {
                let tally: crate::domain::CheckTally = analyser.checks.iter().collect();
                row.checks_total = analyser.checks.len();
                row.checks_passed = tally.passed;
                row.checks_failed = tally.failed;
                row.checks_skipped = tally.skipped;
                row.checks_inconclusive = tally.unavailable;
                row.findings_count = analyser.findings.len();
                row.status = brigade_status_for_counts(
                    row.checks_total,
                    tally.passed,
                    tally.failed,
                    tally.skipped,
                    tally.unavailable,
                );
                row.current_activity = format!(
                    "Evaluated {} checks ({} findings)",
                    row.checks_total, row.findings_count
                );
            } else if row.dwarf_id == DwarfId::Dokumentations {
                row.status = OperationalStatus::Done;
                row.current_activity = String::from("Compiled structured AuditReport");
            }
        }

        // Populate findings table.
        let mut all_findings = Vec::new();
        for analyser in &report.analysers {
            for finding in &analyser.findings {
                let idx = all_findings.len();
                all_findings.push(finding_to_row(
                    idx,
                    analyser.dwarf_id,
                    &display_target,
                    finding,
                ));
            }
        }
        self.findings = all_findings;
        self.refresh_visible_findings();

        // Populate seed target row if no multi-page crawl was loaded.
        if self.target_rows.is_empty() {
            let (http_status, state) = match &report.http {
                CollectorOutcome::Captured { data } => {
                    (Some(data.status_code), TargetInspectionState::Completed)
                }
                CollectorOutcome::Partial { data, .. } => {
                    (Some(data.status_code), TargetInspectionState::Partial)
                }
                CollectorOutcome::Failed { .. } => (None, TargetInspectionState::Failed),
                CollectorOutcome::Unavailable { .. } => (None, TargetInspectionState::Unavailable),
                CollectorOutcome::Skipped { .. } => (None, TargetInspectionState::Partial),
            };
            let has_rendered = report.rendered_history.is_some();
            self.target_rows.push(TargetSurfaceRow {
                display_url: display_target.clone(),
                discovery_source: String::from("seed"),
                depth: 0,
                page_type: String::from("Seed target"),
                http_status,
                state,
                evidence_summary: if has_rendered {
                    String::from("Source + Rendered")
                } else {
                    String::from("Source (Level 1)")
                },
                findings_count: Some(self.findings.len()),
            });
        }

        if self.topology_rows.is_empty() {
            self.build_topology_from_report(report);
        }
    }

    fn populate_targets_from_discovered(&mut self, pages: &[DiscoveredPage]) {
        self.target_rows = pages
            .iter()
            .map(|p| {
                let state = match p.status {
                    PageCrawlStatus::Investigated => TargetInspectionState::Completed,
                    PageCrawlStatus::PartiallyInvestigated => TargetInspectionState::Partial,
                    PageCrawlStatus::ReusedEvidence => TargetInspectionState::ReusedUnchanged,
                    PageCrawlStatus::SkippedBudget | PageCrawlStatus::Excluded => {
                        TargetInspectionState::SkippedBudget
                    }
                    PageCrawlStatus::Unreachable => TargetInspectionState::Failed,
                    PageCrawlStatus::Unknown => TargetInspectionState::Queued,
                };
                TargetSurfaceRow {
                    display_url: sanitize_url_for_display(p.url.as_str(), 100),
                    discovery_source: String::from("crawl"),
                    depth: p.depth,
                    page_type: format!("{:?}", p.page_type),
                    http_status: None,
                    state,
                    evidence_summary: String::from("Source (Level 1)"),
                    findings_count: None,
                }
            })
            .collect();
        self.selected_target_index = 0;
    }

    /// Projects a reconnaissance crawl into the brigade and findings surfaces.
    ///
    /// The crawl retains diagnostics per page, so the workbench can show exactly which rules
    /// fired on which page and with which evidence references. Brigade rows receive the verdict
    /// breakdown, because "0/900 checks" previously meant the counts were never carried across
    /// rather than that nothing was evaluated.
    fn populate_findings_from_crawl(&mut self, crawl: &crate::discovery::CrawlSummary) {
        for total in &crawl.analysis_totals {
            if let Some(row) = self
                .brigade_rows
                .iter_mut()
                .find(|row| row.dwarf_id == total.dwarf_id)
            {
                row.checks_total = total.checks_evaluated;
                row.checks_passed = total.checks_passed;
                row.checks_failed = total.checks_failed;
                row.checks_skipped = total.checks_skipped;
                row.checks_inconclusive = total.checks_unavailable;
                row.findings_count = total.findings_count;
                row.status = if total.checks_evaluated == 0
                    || total.checks_skipped == total.checks_evaluated
                {
                    OperationalStatus::Skipped
                } else {
                    OperationalStatus::Done
                };
                row.current_activity = format!(
                    "{} passed, {} failed, {} skipped, {} unevaluable across the crawled surface",
                    total.checks_passed,
                    total.checks_failed,
                    total.checks_skipped,
                    total.checks_unavailable
                );
            }
        }

        let mut rows = build_systemic_finding_rows(&crawl.systemic_issues, &crawl.page_diagnostics);
        let systemic_rules: std::collections::HashSet<&str> = crawl
            .systemic_issues
            .iter()
            .map(|i| i.rule_id.as_str())
            .collect();

        for page in &crawl.page_diagnostics {
            for finding in &page.findings {
                if systemic_rules.contains(finding.rule_id.as_str()) {
                    continue;
                }
                let index = rows.len();
                let category = finding
                    .evidence_refs
                    .first()
                    .map_or(EvidenceCategory::Http, |reference| {
                        evidence_category_for(reference.source, &reference.detail)
                    });
                rows.push(FindingRow {
                    index,
                    dwarf_id: finding.dwarf_id,
                    rule_id: sanitize_line(finding.rule_id.as_str(), 80),
                    severity: finding.severity,
                    confidence: finding.confidence,
                    evidence_level: EvidenceLevel::Source,
                    target_url: sanitize_url_for_display(&page.url, 120),
                    title: sanitize_line(&finding.title, 120),
                    description: sanitize_multiline(&finding.summary, 360),
                    recommendation: sanitize_multiline(
                        finding
                            .remediation
                            .as_deref()
                            .unwrap_or("No specific remediation guidance."),
                        360,
                    ),
                    evidence_refs: finding
                        .evidence_refs
                        .iter()
                        .map(|reference| EvidenceRef {
                            source: reference.source,
                            detail: sanitize_line(&reference.detail, 140),
                            excerpt: reference.excerpt.as_ref().map(sanitize_excerpt),
                        })
                        .collect(),
                    primary_evidence_category: category,
                });
            }
        }

        append_graph_finding_rows(&mut rows, &crawl.graph_results, crawl.seed.as_str());

        self.findings = rows;
        self.refresh_visible_findings();
    }

    fn populate_targets_from_crawl(&mut self, crawl: &crate::discovery::CrawlSummary) {
        let diagnostics: std::collections::HashMap<&str, &crate::discovery::PageDiagnostics> =
            crawl
                .page_diagnostics
                .iter()
                .map(|page| (page.url.as_str(), page))
                .collect();
        let mut rows = Vec::new();
        for page in &crawl.pages {
            let (state, summary) = match page.status {
                PageCrawlStatus::Investigated => (
                    TargetInspectionState::Completed,
                    String::from("Fetched and analysed"),
                ),
                PageCrawlStatus::PartiallyInvestigated => (
                    TargetInspectionState::Partial,
                    String::from("Fetched with truncated evidence"),
                ),
                PageCrawlStatus::ReusedEvidence => (
                    TargetInspectionState::ReusedUnchanged,
                    String::from("Reused prior fresh evidence"),
                ),
                PageCrawlStatus::SkippedBudget => (
                    TargetInspectionState::SkippedBudget,
                    String::from("Discovered but not acquired within budget"),
                ),
                PageCrawlStatus::Excluded => (
                    TargetInspectionState::SkippedBudget,
                    String::from("Excluded by robots or scope policy"),
                ),
                PageCrawlStatus::Unreachable => (
                    TargetInspectionState::Failed,
                    String::from("Acquisition failed"),
                ),
                PageCrawlStatus::Unknown => (
                    TargetInspectionState::Queued,
                    String::from("Discovered; outcome unknown"),
                ),
            };
            let observed = diagnostics.get(page.url.as_str());
            rows.push(TargetSurfaceRow {
                display_url: sanitize_url_for_display(page.url.as_str(), 100),
                discovery_source: String::from("crawl"),
                depth: page.depth,
                page_type: format!("{:?}", page.page_type),
                http_status: observed.and_then(|page| page.http_status),
                state,
                evidence_summary: summary,
                findings_count: observed.map(|page| page.findings.len()),
            });
        }
        if !rows.is_empty() {
            self.target_rows = rows;
            self.selected_target_index = 0;
        }
    }

    fn populate_targets_from_patrol(&mut self, patrol: &PatrolReport) {
        let mut rows = Vec::new();
        for selected in &patrol.sampling_plan.selections {
            rows.push(TargetSurfaceRow {
                display_url: sanitize_url_for_display(selected.url.as_str(), 100),
                discovery_source: format!("{:?}", selected.reason),
                depth: 0,
                page_type: format!("{:?}", selected.page_type),
                http_status: None,
                state: TargetInspectionState::Completed,
                evidence_summary: String::from("Patrol sample"),
                findings_count: None,
            });
        }
        for reused in &patrol.sampling_plan.reused_urls {
            rows.push(TargetSurfaceRow {
                display_url: sanitize_url_for_display(reused.as_str(), 100),
                discovery_source: String::from("memory"),
                depth: 0,
                page_type: String::from("Remembered"),
                http_status: Some(304),
                state: TargetInspectionState::ReusedUnchanged,
                evidence_summary: String::from("Conditional HTTP verified"),
                findings_count: None,
            });
        }
        if !rows.is_empty() {
            self.target_rows = rows;
            self.selected_target_index = 0;
        }
    }

    fn build_topology_from_snapshot(&mut self, snapshot: &EvidenceSnapshot) {
        let mut rows = Vec::new();
        let root_url = sanitize_url_for_display(snapshot.target.as_str(), 100);
        rows.push(TopologyNodeRow {
            depth: 0,
            relation_kind: "TARGET",
            label: root_url,
            detail: String::from("Seed target"),
            directly_observed: true,
        });

        if let CollectorOutcome::Captured { data: http }
        | CollectorOutcome::Partial { data: http, .. } = &snapshot.http
        {
            for hop in &http.redirect_chain {
                rows.push(TopologyNodeRow {
                    depth: 1,
                    relation_kind: "REDIRECT",
                    label: format!(
                        "{} -> {}",
                        sanitize_url_for_display(&hop.from_url, 60),
                        sanitize_url_for_display(&hop.to_url, 60)
                    ),
                    detail: format!("HTTP {}", hop.status_code),
                    directly_observed: true,
                });
            }
            rows.push(TopologyNodeRow {
                depth: 1,
                relation_kind: "FINAL",
                label: sanitize_url_for_display(&http.final_url, 100),
                detail: format!("HTTP {} ({} B)", http.status_code, http.body_bytes),
                directly_observed: true,
            });
        }

        if let CollectorOutcome::Captured { data: browser }
        | CollectorOutcome::Partial { data: browser, .. } = &snapshot.browser
        {
            for res in browser.resources.iter().take(48) {
                let status_str = res
                    .status_code
                    .map_or_else(|| String::from("---"), |code| format!("HTTP {code}"));
                rows.push(TopologyNodeRow {
                    depth: 2,
                    relation_kind: "RESOURCE",
                    label: sanitize_url_for_display(&res.url, 90),
                    detail: format!("{} | {}", sanitize_line(&res.resource_type, 24), status_str),
                    directly_observed: true,
                });
            }
        }

        self.topology_rows = rows;
        self.selected_topology_index = 0;
    }

    fn build_topology_from_report(&mut self, report: &AuditReport) {
        let mut rows = Vec::new();
        rows.push(TopologyNodeRow {
            depth: 0,
            relation_kind: "TARGET",
            label: sanitize_url_for_display(report.target.as_str(), 100),
            detail: String::from("Saved AuditReport"),
            directly_observed: true,
        });
        if let CollectorOutcome::Captured { data: value }
        | CollectorOutcome::Partial { data: value, .. } = &report.http
        {
            rows.push(TopologyNodeRow {
                depth: 1,
                relation_kind: "FINAL",
                label: sanitize_url_for_display(&value.final_url, 100),
                detail: format!(
                    "HTTP {} ({} redirects)",
                    value.status_code,
                    value.redirect_chain.len()
                ),
                directly_observed: true,
            });
        }
        self.topology_rows = rows;
        self.selected_topology_index = 0;
    }

    fn build_topology_from_crawl(&mut self, crawl: &crate::discovery::CrawlSummary) {
        let mut rows = Vec::new();
        rows.push(TopologyNodeRow {
            depth: 0,
            relation_kind: "SEED",
            label: sanitize_url_for_display(crawl.seed.as_str(), 100),
            detail: format!(
                "{} page(s), {} resource(s)",
                crawl.pages.len(),
                crawl.resources.len()
            ),
            directly_observed: true,
        });
        let auth_urls: std::collections::BTreeSet<&str> = crawl
            .page_diagnostics
            .iter()
            .filter(|d| matches!(d.http_status, Some(401 | 403)))
            .map(|d| d.url.as_str())
            .collect();
        for page in crawl.pages.iter().take(64) {
            let relation_kind = if auth_urls.contains(page.url.as_str()) {
                "AUTH_BOUND"
            } else {
                "PAGE"
            };
            rows.push(TopologyNodeRow {
                depth: page.depth.clamp(1, 4),
                relation_kind,
                label: sanitize_url_for_display(page.url.as_str(), 96),
                detail: format!("{:?} | {:?}", page.page_type, page.status),
                directly_observed: page.status == PageCrawlStatus::Investigated,
            });
        }
        for res in crawl.resources.iter().take(48) {
            let status_str = res
                .http_status
                .map_or_else(|| String::from("---"), |code| format!("HTTP {code}"));
            rows.push(TopologyNodeRow {
                depth: 2,
                relation_kind: "RESOURCE",
                label: sanitize_url_for_display(res.url.as_str(), 90),
                detail: format!("{:?} | {}", res.kind, status_str),
                directly_observed: true,
            });
        }
        let graph = crate::investigation::asset_graph::AssetGraph::from_crawl_summary(
            crawl.seed.as_str(),
            "tui",
            crawl,
            0,
        );
        self.topology_risk = Some(crate::application::topology_risk(&graph));
        self.topology_rows = rows;
        self.selected_topology_index = 0;
    }

    fn populate_history(&mut self, reports: Vec<AuditReport>) {
        self.history_rows = reports
            .iter()
            .enumerate()
            .map(|(index, r)| {
                let mut total_findings = 0usize;
                let mut high_or_crit = 0usize;
                let mut total_checks = 0usize;
                let mut passed_checks = 0usize;
                for a in &r.analysers {
                    total_findings += a.findings.len();
                    high_or_crit += a
                        .findings
                        .iter()
                        .filter(|f| matches!(f.severity, Severity::Critical | Severity::High))
                        .count();
                    total_checks += a.checks.len();
                    passed_checks += a
                        .checks
                        .iter()
                        .filter(|c| matches!(c, crate::domain::CheckStatus::Passed { .. }))
                        .count();
                }
                let http_status = match &r.http {
                    CollectorOutcome::Captured { data: value }
                    | CollectorOutcome::Partial { data: value, .. } => {
                        format!("HTTP {}", value.status_code)
                    }
                    CollectorOutcome::Failed { .. } => String::from("FAILED"),
                    CollectorOutcome::Unavailable { .. } => String::from("UNAVAILABLE"),
                    CollectorOutcome::Skipped { .. } => String::from("SKIPPED"),
                };
                HistoryEntryRow {
                    index,
                    captured_at_unix_secs: r.captured_at_unix_secs,
                    target: sanitize_url_for_display(r.target.as_str(), 80),
                    http_status,
                    findings_count: total_findings,
                    high_or_crit_count: high_or_crit,
                    checks_summary: format!("{passed_checks}/{total_checks} passed"),
                    has_rendered_history: r.rendered_history.is_some(),
                }
            })
            .collect();

        if reports.len() >= 2 && self.regression.is_none() {
            let baseline = &reports[reports.len() - 2];
            let current = &reports[reports.len() - 1];
            if baseline.target.as_str() == current.target.as_str() {
                self.regression = Some(crate::persistence::diff_reports(baseline, current));
            }
        }
        self.history_reports = reports;
        self.selected_history_index = self.history_rows.len().saturating_sub(1);
    }

    /// Recomputes the regression diff in `8:History` comparing the selected baseline entry
    /// against the latest loaded report.
    pub fn compare_selected_history_entry(&mut self) {
        if self.history_reports.len() < 2 {
            return;
        }
        let latest_idx = self.history_reports.len() - 1;
        let baseline_idx = self
            .selected_history_index
            .min(latest_idx.saturating_sub(1));
        let baseline = &self.history_reports[baseline_idx];
        let current = &self.history_reports[latest_idx];
        if baseline.target.as_str() != current.target.as_str() {
            self.regression = None;
            self.status_message = format!(
                "History runs #{} and #{} target different URLs and are not comparable.",
                baseline_idx + 1,
                latest_idx + 1
            );
            return;
        }
        self.regression = Some(crate::persistence::diff_reports(baseline, current));
        self.status_message = format!(
            "Compared history run #{} (baseline) -> #{} (latest).",
            baseline_idx + 1,
            latest_idx + 1
        );
    }
}

fn initial_collector_statuses() -> Vec<(CollectorId, OperationalStatus, String)> {
    vec![
        (
            CollectorId::Http,
            OperationalStatus::Waiting,
            "Not started".to_owned(),
        ),
        (
            CollectorId::Tls,
            OperationalStatus::Waiting,
            "Not started".to_owned(),
        ),
        (
            CollectorId::Browser,
            OperationalStatus::Waiting,
            "Not scheduled".to_owned(),
        ),
        (
            CollectorId::Axe,
            OperationalStatus::Waiting,
            "Not scheduled".to_owned(),
        ),
        (
            CollectorId::Lighthouse,
            OperationalStatus::Waiting,
            "Not scheduled".to_owned(),
        ),
    ]
}

/// Maps a dwarf's check counts to an honest operational status so zero-evaluated or
/// all-unavailable runs never render as `Done`.
pub(crate) const fn brigade_status_for_counts(
    total: usize,
    passed: usize,
    failed: usize,
    skipped: usize,
    unavailable: usize,
) -> OperationalStatus {
    if total == 0 {
        OperationalStatus::Unavailable
    } else if skipped == total {
        OperationalStatus::Skipped
    } else if passed + failed == 0 {
        OperationalStatus::Unavailable
    } else if unavailable > 0 {
        OperationalStatus::Partial
    } else {
        OperationalStatus::Done
    }
}

#[cfg(test)]
mod tests;
