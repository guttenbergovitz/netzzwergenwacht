//! Typed user actions, reducer events, and background effects for Zwergenleitstand.

use std::path::PathBuf;

use crate::domain::AuditTarget;
use crate::events::{DiagnosticEvent, DiagnosticRunMode};
use crate::tui::state::{EvidenceCategory, WorkbenchView};

/// User-triggered actions translated from keyboard input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAction {
    /// Switch to the next workbench view.
    NextView,
    /// Switch to the previous workbench view.
    PrevView,
    /// Select a specific workbench view (`1`–`9`).
    SelectView(WorkbenchView),
    /// Move selection down by one row in the active view.
    MoveDown,
    /// Move selection up by one row in the active view.
    MoveUp,
    /// Move left or select previous sub-category / collapse node.
    MoveLeft,
    /// Move right or select next sub-category / expand node.
    MoveRight,
    /// Jump to the first row in the active list.
    FirstItem,
    /// Jump to the last row in the active list.
    LastItem,
    /// Move one page up (`16` rows).
    PageUp,
    /// Move one page down (`16` rows).
    PageDown,
    /// Activate or inspect the selected item (or start run from Launcher).
    Activate,
    /// Close modal / clear search / return from drill-down.
    BackOrClose,
    /// Open or focus the search/filter bar.
    OpenSearch,
    /// Cycle the active sort order in Findings view.
    CycleSort,
    /// Cycle severity filter in Findings view.
    CycleSeverityFilter,
    /// Cycle specialist/dwarf filter in Findings view.
    CycleSpecialistFilter,
    /// Scroll the finding details pane down.
    ScrollDetailDown,
    /// Scroll the finding details pane up.
    ScrollDetailUp,
    /// Select an evidence category directly.
    SelectEvidenceCategory(EvidenceCategory),
    /// Open the Launcher modal to configure or start a new run.
    OpenLauncher,
    /// Save the current report to disk (`report.json` or configured output path).
    SaveCurrentReport,
    /// Export the current audit report as a self-contained HTML file.
    ExportHtmlReport,
    /// Export the current audit report findings as grouped remediation handoff Markdown.
    ExportHandoffMarkdown,
    /// Cycle theme mode (`StandardDark` -> `HighContrast` -> `Monochrome`).
    CycleTheme,
    /// Toggle ASCII glyph fallback mode.
    ToggleAscii,
    /// Toggle the context-sensitive Help overlay.
    ToggleHelp,
    /// Toggle the Mission Review overlay.
    ToggleReview,
    /// Toggle the Level 3 approvals and per-intent steering modal.
    ToggleApprovalModal,
    /// Approve the selected pending Level 3 `ApprovalRequest`.
    ApproveSelectedRequest,
    /// Reject the selected pending Level 3 `ApprovalRequest`.
    RejectSelectedRequest,
    /// Toggle pause/resume on the selected queued acquisition intent.
    SteerIntentTogglePause,
    /// Cancel the selected non-terminal acquisition intent.
    SteerIntentCancel,
    /// Raise priority of the selected acquisition intent.
    SteerIntentPrioritise,
    /// Lower priority of the selected acquisition intent.
    SteerIntentDeprioritise,
    /// Request cancellation of the active diagnostic run.
    CancelRun,
    /// Request application exit.
    Quit,
    /// Append a character to the currently focused text input (Launcher or Search).
    InputChar(char),
    /// Delete the last character in the currently focused text input.
    InputBackspace,
    /// Clear the currently focused text input.
    InputClear,
}

/// Parameters required to launch a background diagnostic task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunLaunchSpec {
    /// Validated audit target.
    pub target: AuditTarget,
    /// Selected execution mode.
    pub mode: DiagnosticRunMode,
    /// Whether Level 2 headless browser collection is enabled.
    pub enable_browser: bool,
    /// Whether Level 2 `axe-core` collection is enabled.
    pub enable_axe: bool,
    /// Whether Level 2 Lighthouse collection is enabled.
    pub enable_lighthouse: bool,
    /// Provider family selected for agentic modes.
    pub provider: crate::config::ProviderKind,
    /// Model identifier selected for agentic modes; empty means "use configuration".
    pub model: String,
    /// Directory for the persisted application-wide evidence store.
    pub evidence_dir: std::path::PathBuf,
    /// Page bound for a reconnaissance crawl.
    pub max_pages: usize,
    /// Link-following depth bound for a reconnaissance crawl.
    pub max_depth: usize,
}

/// Top-level reducer inputs combining user actions, engine events, and task completions.
#[derive(Debug, Clone)]
pub enum AppAction {
    /// Keyboard or operator action.
    User(UserAction),
    /// Terminal resize event.
    Resize(u16, u16),
    /// Periodic tick (`100 ms`) updating elapsed timers.
    Tick,
    /// Live diagnostic event received from the background engine task.
    Diagnostic(Box<DiagnosticEvent>),
    /// Background diagnostic run finished and delivered its authoritative artefacts.
    RunFinished(Box<crate::tui::state::DiagnosticArtefacts>),
    /// Background diagnostic run failed with a terminal error message.
    ///
    /// Actions are cloned, compared and logged by the reducer, so failures cross this boundary
    /// as the operator-visible text of a `TuiError` rather than as the typed error itself.
    RunFailed(String),
    /// Background report save completed; the error is operator-visible text (see `RunFailed`).
    ReportSaved(Result<PathBuf, String>),
    /// A connection test finished with an explicit outcome.
    ConnectionTested(crate::intelligence::ConnectionOutcome),
    /// Model discovery returned the identifiers the provider advertises.
    ModelsDiscovered(Vec<String>),
    /// Model discovery failed with the given reason.
    ModelDiscoveryFailed(String),
    /// The background task observed a cancellation request and has fully stopped,
    /// or the escalation deadline expired and the task was force-terminated.
    CancellationSettled {
        /// `true` when the cooperative deadline expired before the task stopped.
        escalated: bool,
    },
    /// The runs the evidence store listed, newest first, or why they could not be read.
    SitesRead(Result<Vec<nzw_contracts::workbench::RunSummaryView>, String>),
    /// A saved run read in full, or `None` when it is not in the store.
    RunRead(Result<Option<Box<crate::tui::state::RunBrowse>>, String>),
}

/// Side-effects requested by the pure state reducer and executed by the runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEffect {
    /// Spawn a background diagnostic run with the given specification.
    StartRun(RunLaunchSpec),
    /// Signal the active cancellation token to stop the running diagnostic task.
    CancelActiveRun,
    /// Send a live operator approval decision or intent steering command to an active investigation.
    SendOperatorCommand(crate::investigation::OperatorCommand),
    /// Run a non-billable reachability/authentication check against the configured provider.
    TestConnection {
        /// Provider and model to check.
        spec: crate::config::ModelSpec,
        /// Credential to use, or `None` when the provider needs none.
        credential: Option<crate::credentials::SessionSecret>,
    },
    /// Send an explicit, billable minimal completion to the configured provider.
    TestInvocation {
        /// Provider and model to invoke.
        spec: crate::config::ModelSpec,
        /// Credential to use, or `None` when the provider needs none.
        credential: Option<crate::credentials::SessionSecret>,
    },
    /// Cancel any in-flight connection or invocation test.
    CancelConnectionTest,
    /// Ask the configured provider which models it advertises.
    DiscoverModels {
        /// Provider and endpoint to query.
        spec: crate::config::ModelSpec,
        /// Credential to use, or `None` when the provider needs none.
        credential: Option<crate::credentials::SessionSecret>,
    },
    /// Persist the current [`crate::analysis::AuditReport`] to the specified path.
    SaveReport(PathBuf),
    /// Read the list of recorded runs from the evidence store.
    ReadSites,
    /// Read one recorded run and its findings from the evidence store.
    ReadRun(nzw_contracts::workbench::RunRef),
    /// Terminate the TUI event loop and restore the terminal.
    Quit,
}
