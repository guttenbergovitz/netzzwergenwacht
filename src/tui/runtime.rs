//! Asynchronous event loop, background diagnostic runner, and file loader for Zwergenleitstand.

mod crawl;
mod retention;

use crate::analysis::AuditReport;
use crate::domain::{AuditTarget, ExecutionBudget, TargetError, TargetPolicy};
use crate::events::{
    CollectorId, DiagnosticEventPayload, DiagnosticEventReceiver, DiagnosticEventSink,
    DiagnosticRunMode, EventContext, RunId, diagnostic_event_channel,
};
use crate::intelligence::ConnectionOutcome;
use crate::investigation::{self, InvestigationBudget, InvestigationReport, LiveDiagnosticBackend};
use crate::patrol::{self, PatrolBudget, PatrolReport};
use crate::persistence;
use crate::tui::action::{AppAction, AppEffect, RunLaunchSpec};
use crate::tui::keymap::translate_key_event;
use crate::tui::reducer::reduce;
use crate::tui::state::{AppState, DiagnosticArtefacts, RunLifecycleState};
use crate::tui::terminal::TerminalSession;
use crate::tui::theme::{GlyphSet, ThemeMode};
use crate::tui::views::render;
use crossterm::event::{self, Event};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use self::crawl::{CrawlRequest, run_reconnaissance_crawl};

static RUN_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Time the runtime waits for cooperative shutdown before force-terminating a task.
const CANCELLATION_DEADLINE: Duration = Duration::from_secs(10);

/// Startup configuration passed from the CLI (`nzw tui` or `--tui`) into the workbench runtime.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent launch switches, not a state machine"
)]
#[derive(Debug, Clone)]
pub struct TuiStartupOptions {
    /// Optional initial target URL. If `Some` and no report/history path is provided, starts immediately.
    pub target: Option<String>,
    /// Initial run mode when launching a live run.
    pub mode: DiagnosticRunMode,
    /// Enable Level 2 headless browser collection.
    pub enable_browser: bool,
    /// Enable Level 2 `axe-core` collection.
    pub enable_axe: bool,
    /// Enable Level 2 Lighthouse collection.
    pub enable_lighthouse: bool,
    /// Optional path to an existing JSON report (`AuditReport`, `InvestigationReport`, or `PatrolReport`).
    pub report_path: Option<PathBuf>,
    /// Optional path to a JSONL audit history file for offline regression inspection.
    pub history_path: Option<PathBuf>,
    /// Optional default output path for saving reports (`w`).
    pub output_path: Option<PathBuf>,
    /// Target validation policy (e.g. `--allow-local`).
    pub policy: TargetPolicy,
    /// Resolved configuration for this session, when one was loaded or discovered.
    pub config: Option<crate::config::AppConfig>,
    /// Human-readable description of where that configuration came from.
    pub config_source: Option<String>,
    /// Directory for persistent patrol memory. Shared with `nzw patrol` so the
    /// workbench continues the same application history instead of starting fresh.
    pub memory_dir: PathBuf,
    /// Directory for the application-wide evidence store written by reconnaissance crawls.
    pub evidence_dir: PathBuf,
    /// Page bound applied to reconnaissance crawls launched from the workbench.
    pub max_pages: usize,
    /// Link-following depth bound applied to reconnaissance crawls.
    pub max_depth: usize,
    /// Execution budget governing network, browser, and LLM limits.
    pub budget: ExecutionBudget,
    /// Investigation objective for `AgenticInvestigation` mode.
    pub objective: String,
    /// Optional explicitly forced theme mode (`--monochrome` or `--high-contrast`).
    pub theme_mode: Option<ThemeMode>,
    /// Force ASCII-only borders and indicators (`--ascii`).
    pub ascii_only: bool,
}

impl Default for TuiStartupOptions {
    fn default() -> Self {
        Self {
            target: None,
            mode: DiagnosticRunMode::DeterministicCheck,
            enable_browser: false,
            enable_axe: false,
            enable_lighthouse: false,
            report_path: None,
            history_path: None,
            output_path: None,
            config: None,
            config_source: None,
            policy: TargetPolicy::PublicOnly,
            memory_dir: PathBuf::from(crate::patrol::memory::DEFAULT_MEMORY_DIR),
            evidence_dir: PathBuf::from(".nzw/evidence"),
            max_pages: 50,
            max_depth: 2,
            budget: ExecutionBudget::default(),
            objective: String::from(
                "Identify high-impact web quality, reliability, accessibility, and security issues",
            ),
            theme_mode: None,
            ascii_only: false,
        }
    }
}

/// Why a workbench operation failed.
///
/// The workbench shows these messages to the operator, so Display text is plain and names the
/// file or stage involved. `Cancelled` is a distinct variant because an operator abort is not a
/// failure of the diagnostic run.
#[derive(Debug, thiserror::Error)]
pub enum TuiError {
    /// A report file could not be read.
    #[error("failed to read report {}: {source}", path.display())]
    ReadReport {
        /// File that was requested.
        path: PathBuf,
        /// Operating-system error.
        source: io::Error,
    },
    /// The file parsed as JSON but matches no known report schema.
    #[error(
        "{} is not a valid AuditReport, InvestigationReport, or PatrolReport JSON document",
        path.display()
    )]
    UnrecognisedReport {
        /// File that was requested.
        path: PathBuf,
    },
    /// An audit history file could not be loaded.
    #[error("failed to load history {}: {source}", path.display())]
    LoadHistory {
        /// File that was requested.
        path: PathBuf,
        /// Persistence error.
        source: persistence::PersistenceError,
    },
    /// There is no completed audit report to save.
    #[error("no completed audit report available to save")]
    NoReportToSave,
    /// The destination directory could not be created.
    #[error("failed to create directory {}: {source}", path.display())]
    CreateDirectory {
        /// Directory that was requested.
        path: PathBuf,
        /// Operating-system error.
        source: io::Error,
    },
    /// The HTML report could not be written.
    #[error("failed to write HTML report to {}: {source}", path.display())]
    WriteHtml {
        /// File that was requested.
        path: PathBuf,
        /// Operating-system error.
        source: io::Error,
    },
    /// The report could not be appended to the history file.
    #[error("failed to save report to {}: {source}", path.display())]
    SaveReport {
        /// File that was requested.
        path: PathBuf,
        /// Persistence error.
        source: persistence::PersistenceError,
    },
    /// The startup URL was rejected.
    #[error("invalid target URL '{raw}': {source}")]
    InvalidTarget {
        /// URL as the operator typed it.
        raw: String,
        /// Validation error.
        source: TargetError,
    },
    /// The target policy refused the run.
    #[error("target blocked by policy: {0}")]
    TargetBlocked(#[source] TargetError),
    /// The operator cancelled the run.
    #[error("cancelled by operator before {stage}")]
    Cancelled {
        /// Stage that had not started yet.
        stage: &'static str,
    },
    /// A finished run could not be retained in the evidence store.
    #[error("evidence not stored at {}: {source}", path.display())]
    EvidenceNotStored {
        /// Store location.
        path: PathBuf,
        /// Why the run could not be recorded.
        source: crate::orchestration::PersistError,
    },
    /// Agentic investigation was requested without a model for `KommandantZwerg`.
    #[error(
        "agentic investigation needs a model configured for KommandantZwerg; set a provider and model in the Launcher, or provide a configuration file. No model was substituted."
    )]
    NoInvestigationModel,
    /// Drawing a frame failed.
    #[error("render failed: {0}")]
    Render(#[source] io::Error),
    /// A view panicked while drawing a frame.
    #[error("render panicked: {message}")]
    RenderPanicked {
        /// Panic payload text.
        message: String,
    },
}

/// Loads an offline JSON report (`AuditReport`, `InvestigationReport`, or `PatrolReport`) into [`DiagnosticArtefacts`].
///
/// # Errors
///
/// Returns an error string if the file cannot be read or does not match any known report schema.
pub fn load_offline_report(path: &Path) -> Result<DiagnosticArtefacts, TuiError> {
    let raw = std::fs::read_to_string(path).map_err(|source| TuiError::ReadReport {
        path: path.to_path_buf(),
        source,
    })?;

    if let Ok(audit_report) = serde_json::from_str::<AuditReport>(&raw) {
        return Ok(DiagnosticArtefacts {
            target: audit_report.target.as_str().to_owned(),
            mode: DiagnosticRunMode::OfflineExploration,
            snapshot: None,
            audit_report: Some(audit_report),
            investigation_report: None,
            patrol_report: None,
            crawl_summary: None,
            history_reports: Vec::new(),
            regression_report: None,
            elapsed_ms: 0,
        });
    }

    if let Ok(inv_report) = serde_json::from_str::<InvestigationReport>(&raw) {
        return Ok(DiagnosticArtefacts {
            target: inv_report.target.as_str().to_owned(),
            mode: DiagnosticRunMode::AgenticInvestigation,
            snapshot: inv_report.snapshot.clone(),
            audit_report: inv_report.initial_report.clone(),
            investigation_report: Some(inv_report),
            patrol_report: None,
            crawl_summary: None,
            history_reports: Vec::new(),
            regression_report: None,
            elapsed_ms: 0,
        });
    }

    if let Ok(patrol_report) = serde_json::from_str::<PatrolReport>(&raw) {
        let target = patrol_report.target.as_str().to_owned();
        let first_inv = patrol_report.investigation.clone();
        let first_audit = first_inv
            .as_ref()
            .and_then(|inv| inv.initial_report.clone());
        let retained_snapshot = first_inv.as_ref().and_then(|inv| inv.snapshot.clone());
        return Ok(DiagnosticArtefacts {
            target,
            mode: DiagnosticRunMode::AutonomousPatrol,
            snapshot: retained_snapshot,
            audit_report: first_audit,
            investigation_report: first_inv,
            patrol_report: Some(patrol_report),
            crawl_summary: None,
            history_reports: Vec::new(),
            regression_report: None,
            elapsed_ms: 0,
        });
    }

    Err(TuiError::UnrecognisedReport {
        path: path.to_path_buf(),
    })
}

/// Loads a JSONL audit history file into [`DiagnosticArtefacts`] and computes the latest regression diff.
///
/// # Errors
///
/// Returns an error string if the history file cannot be read or parsed.
pub fn load_offline_history(path: &Path) -> Result<DiagnosticArtefacts, TuiError> {
    let reports = persistence::load_reports(path).map_err(|source| TuiError::LoadHistory {
        path: path.to_path_buf(),
        source,
    })?;
    let latest = reports.last().cloned();
    let target = latest.as_ref().map_or_else(
        || String::from("https://example.org"),
        |r| r.target.as_str().to_owned(),
    );
    let regression_report = if reports.len() >= 2 {
        let prior = &reports[..reports.len() - 1];
        let current = &reports[reports.len() - 1];
        Some(persistence::diff_history(prior, current))
    } else {
        None
    };

    Ok(DiagnosticArtefacts {
        target,
        mode: DiagnosticRunMode::OfflineExploration,
        snapshot: None,
        audit_report: latest,
        investigation_report: None,
        patrol_report: None,
        crawl_summary: None,
        history_reports: reports,
        regression_report,
        elapsed_ms: 0,
    })
}

/// Saves the current [`AuditReport`] from [`AppState`] to the target JSONL/JSON path.
///
/// # Errors
///
/// Returns an error string if no report is available in state or if writing to disk fails.
pub fn save_current_report(state: &AppState, path: &Path) -> Result<PathBuf, TuiError> {
    let report = state
        .audit_report
        .as_ref()
        .ok_or(TuiError::NoReportToSave)?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if matches!(ext.as_deref(), Some("html" | "htm" | "md" | "markdown")) {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| TuiError::CreateDirectory {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let body = if matches!(ext.as_deref(), Some("md" | "markdown")) {
            let partial = state.lifecycle == RunLifecycleState::Partial;
            crate::remediation::render_audit_handoffs_markdown(report, 1, partial)
        } else {
            let assessment = crate::analysis::assessment::assess_audit_report(report);
            crate::report_html::render_audit_html(report, &assessment)
        };
        std::fs::write(path, body).map_err(|source| TuiError::WriteHtml {
            path: path.to_path_buf(),
            source,
        })?;
    } else {
        persistence::append_report(path, report).map_err(|source| TuiError::SaveReport {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(path.to_path_buf())
}

/// Builds the initial [`AppState`] and optional startup [`AppEffect`] from [`TuiStartupOptions`].
///
/// # Errors
///
/// Returns an error string if an explicitly requested `--report`, `--history`, or startup URL fails validation.
pub fn initialise_state(
    options: &TuiStartupOptions,
) -> Result<(AppState, Vec<AppEffect>), TuiError> {
    let theme_mode = options
        .theme_mode
        .unwrap_or_else(ThemeMode::detect_from_env);
    let glyphs = if options.ascii_only {
        GlyphSet::Ascii
    } else {
        GlyphSet::detect_from_env()
    };

    let mut state = AppState::new(theme_mode, glyphs);
    state.output_path.clone_from(&options.output_path);
    state.launcher.mode = options.mode;
    state.launcher.enable_browser = options.enable_browser;
    state.launcher.enable_axe = options.enable_axe;
    state.launcher.enable_lighthouse = options.enable_lighthouse;
    state.launcher.policy = options.policy;
    if let Some(config) = &options.config {
        let kommandant = config
            .models
            .resolve_for_dwarf(crate::brigade::DwarfId::Kommandant);
        state.launcher.provider = kommandant.provider;
        state.launcher.model_input.clone_from(&kommandant.model);
        state.config = Some(config.clone());
    }
    state.config_source.clone_from(&options.config_source);
    state.evidence_dir.clone_from(&options.evidence_dir);
    state.crawl_max_pages = options.max_pages;
    state.crawl_max_depth = options.max_depth;

    if let Some(target) = &options.target {
        state.launcher.target_input.clone_from(target);
        state.target_url.clone_from(target);
    }

    if let Some(report_path) = &options.report_path {
        let mut artefacts = load_offline_report(report_path)?;
        if let Some(history_path) = &options.history_path {
            let hist = load_offline_history(history_path)?;
            artefacts.history_reports = hist.history_reports;
            artefacts.regression_report = hist.regression_report;
        }
        state.launcher.open = false;
        state.ingest_artefacts(artefacts);
        state.status_message = format!("Loaded offline report from {}", report_path.display());
        return Ok((state, Vec::new()));
    }

    if let Some(history_path) = &options.history_path {
        let artefacts = load_offline_history(history_path)?;
        state.launcher.open = false;
        state.ingest_artefacts(artefacts);
        state.active_view = crate::tui::state::WorkbenchView::History;
        state.status_message = format!("Loaded audit history from {}", history_path.display());
        return Ok((state, Vec::new()));
    }

    if let Some(raw_target) = &options.target {
        let validated = parse_target_with_policy(raw_target, options.policy).map_err(|source| {
            TuiError::InvalidTarget {
                raw: raw_target.clone(),
                source,
            }
        })?;
        state.launcher.open = false;
        state.lifecycle = state
            .lifecycle
            .on(crate::run_lifecycle::LifecycleEvent::Started);
        validated.as_str().clone_into(&mut state.target_url);
        state.run_mode = options.mode;
        let spec = RunLaunchSpec {
            provider: crate::config::ProviderKind::OpenAi,
            model: String::new(),
            target: validated,
            mode: options.mode,
            enable_browser: options.enable_browser,
            enable_axe: options.enable_axe,
            enable_lighthouse: options.enable_lighthouse,
            evidence_dir: options.evidence_dir.clone(),
            max_pages: options.max_pages,
            max_depth: options.max_depth,
        };
        return Ok((state, vec![AppEffect::StartRun(spec)]));
    }

    Ok((state, Vec::new()))
}

fn parse_target_with_policy(raw: &str, policy: TargetPolicy) -> Result<AuditTarget, TargetError> {
    AuditTarget::parse(raw, policy)
}

struct ActiveBackgroundTask {
    handle: JoinHandle<()>,
    event_rx: DiagnosticEventReceiver,
    result_rx: mpsc::Receiver<Result<DiagnosticArtefacts, TuiError>>,
    /// Cooperative cancellation token observed by the background runner.
    cancel: watch::Sender<bool>,
    /// Optional bounded channel delivering live L3 approval and steering commands to an investigation.
    operator_tx: Option<mpsc::Sender<investigation::OperatorCommand>>,
    /// Deadline after which the runtime stops waiting for a cooperative shutdown.
    cancel_deadline: Option<Instant>,
}

impl ActiveBackgroundTask {
    /// Requests cooperative cancellation and arms the escalation deadline.
    ///
    /// The task is not aborted here: the runtime only reports `Cancelled` once the
    /// join handle finishes, so child processes and browser sessions are confirmed
    /// gone rather than merely assumed to be.
    fn request_cancellation(&mut self) {
        // Send fails only when the run task already dropped its receiver, i.e. it has finished.
        let _ = self.cancel.send(true);
        self.cancel_deadline = Some(Instant::now() + CANCELLATION_DEADLINE);
    }
}

/// Runs the interactive Zwergenleitstand TUI session until the operator exits.
///
/// # Errors
///
/// Returns an `io::Error` if terminal setup, rendering, or startup report loading fails.
/// Renders one frame, converting a view-layer panic into an error instead of an
/// abort so the operator sees which subsystem failed.
fn render_guarded(session: &mut TerminalSession, state: &AppState) -> Result<(), TuiError> {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session
            .terminal_mut()
            .draw(|frame| render(frame, state))
            .map(|_| ())
    }));
    match outcome {
        Ok(result) => result.map_err(TuiError::Render),
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_owned());
            Err(TuiError::RenderPanicked { message })
        }
    }
}

/// Runs the Zwergenleitstand until the operator quits.
///
/// # Errors
///
/// Returns an I/O or state-initialisation error, including a view-layer panic converted
/// into a diagnostic message.
pub async fn run_tui(options: TuiStartupOptions) -> io::Result<()> {
    let (mut state, initial_effects) = initialise_state(&options)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;

    let mut session = TerminalSession::enter()?;
    if let Ok(size) = session.terminal_mut().size() {
        state.terminal_width = size.width;
        state.terminal_height = size.height;
    }

    let mut runtime = TuiRuntime {
        state,
        options: &options,
        active_task: None,
        pending_connection_test: None,
        pending_model_discovery: None,
        pending_sites_read: None,
        pending_run_read: None,
        pending_effects: initial_effects.into(),
    };
    let mut last_tick = Instant::now();
    let tick_rate = Duration::from_millis(100);

    loop {
        if runtime.apply_effects() {
            return Ok(());
        }
        runtime.poll_probes();
        if runtime.state.should_quit {
            runtime.stop_active_run();
            return Ok(());
        }
        runtime.settle_cancellation();
        runtime.drain_run();

        render_guarded(&mut session, &runtime.state).map_err(io::Error::other)?;

        let timeout = tick_rate.saturating_sub(last_tick.elapsed());
        if event::poll(timeout)? {
            runtime.handle_event(&event::read()?);
        }
        if last_tick.elapsed() >= tick_rate {
            runtime.dispatch(AppAction::Tick);
            last_tick = Instant::now();
        }
    }
}

struct PendingConnectionProbe {
    rx: mpsc::Receiver<ConnectionOutcome>,
    handle: tokio::task::JoinHandle<()>,
}

/// Everything the event loop mutates: the application state, the background run and the
/// in-flight probes, plus the effects still waiting to be executed.
struct TuiRuntime<'a> {
    state: AppState,
    options: &'a TuiStartupOptions,
    active_task: Option<ActiveBackgroundTask>,
    pending_connection_test: Option<PendingConnectionProbe>,
    pending_model_discovery: Option<mpsc::Receiver<Result<Vec<String>, String>>>,
    pending_sites_read: Option<mpsc::Receiver<AppAction>>,
    pending_run_read: Option<mpsc::Receiver<AppAction>>,
    pending_effects: std::collections::VecDeque<AppEffect>,
}

impl TuiRuntime<'_> {
    /// Feeds one action to the reducer and queues the effects it asks for.
    fn dispatch(&mut self, action: AppAction) {
        let effects = reduce(&mut self.state, action);
        self.pending_effects.extend(effects);
    }

    /// Cancels and aborts the background run, if any.
    fn stop_active_run(&mut self) {
        if let Some(mut prev) = self.active_task.take() {
            prev.request_cancellation();
            prev.handle.abort();
        }
    }

    /// Executes queued effects. Returns `true` when an effect asked to quit.
    fn apply_effects(&mut self) -> bool {
        while let Some(effect) = self.pending_effects.pop_front() {
            match effect {
                AppEffect::StartRun(spec) => self.start_run(spec),
                AppEffect::CancelActiveRun => {
                    if let Some(task) = &mut self.active_task {
                        task.request_cancellation();
                    }
                }
                AppEffect::SendOperatorCommand(cmd) => {
                    let message = match self
                        .active_task
                        .as_ref()
                        .and_then(|task| task.operator_tx.as_ref())
                    {
                        Some(tx) => match tx.try_send(cmd) {
                            Ok(()) => "Queued live operator command for the active investigation.",
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                "Operator command queue is full; try again shortly."
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                "Active investigation no longer accepts operator commands."
                            }
                        },
                        None => {
                            "No active investigation run is listening; decision recorded locally."
                        }
                    };
                    self.state.push_activity(message);
                }
                AppEffect::TestConnection { spec, credential } => {
                    self.cancel_connection_probe();
                    self.pending_connection_test =
                        Some(spawn_connection_probe(spec, credential, false));
                }
                AppEffect::TestInvocation { spec, credential } => {
                    self.cancel_connection_probe();
                    self.pending_connection_test =
                        Some(spawn_connection_probe(spec, credential, true));
                }
                AppEffect::CancelConnectionTest => {
                    self.cancel_connection_probe();
                }
                AppEffect::DiscoverModels { spec, credential } => {
                    self.pending_model_discovery = Some(spawn_model_discovery(spec, credential));
                }
                AppEffect::ReadSites => {
                    self.pending_sites_read =
                        Some(spawn_read_sites(self.state.evidence_dir.clone()));
                }
                AppEffect::ReadRun(run) => {
                    self.pending_run_read =
                        Some(spawn_read_run(self.state.evidence_dir.clone(), run));
                }
                AppEffect::SaveReport(path) => {
                    let res = save_current_report(&self.state, &path);
                    self.dispatch(AppAction::ReportSaved(res.map_err(|err| err.to_string())));
                }
                AppEffect::Quit => {
                    self.stop_active_run();
                    return true;
                }
            }
        }
        false
    }

    fn start_run(&mut self, spec: RunLaunchSpec) {
        self.stop_active_run();
        let seq = RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let run_id = RunId::new(format!("run-{seq:04}"));
        self.state.active_run_id = Some(run_id.as_str().to_owned());
        let router = build_run_router(&spec, &self.state, self.options.config.as_ref());
        self.active_task = Some(spawn_background_run(
            run_id,
            spec,
            self.options.policy,
            self.options.budget,
            self.options.objective.clone(),
            self.options.memory_dir.clone(),
            router,
        ));
    }

    /// Aborts any in-flight connection or invocation probe and drops its receiver.
    fn cancel_connection_probe(&mut self) {
        if let Some(pending) = self.pending_connection_test.take() {
            pending.handle.abort();
        }
    }

    /// Delivers finished connection tests and model discoveries to the reducer.
    fn poll_probes(&mut self) {
        if let Some(pending) = &mut self.pending_connection_test
            && let Ok(outcome) = pending.rx.try_recv()
        {
            self.pending_connection_test = None;
            self.dispatch(AppAction::ConnectionTested(outcome));
        }
        for pending in [&mut self.pending_sites_read, &mut self.pending_run_read] {
            if let Some(rx) = pending
                && let Ok(action) = rx.try_recv()
            {
                *pending = None;
                self.pending_effects.extend(reduce(&mut self.state, action));
            }
        }
        if let Some(rx) = &mut self.pending_model_discovery
            && let Ok(result) = rx.try_recv()
        {
            self.pending_model_discovery = None;
            self.dispatch(match result {
                Ok(models) => AppAction::ModelsDiscovered(models),
                Err(reason) => AppAction::ModelDiscoveryFailed(reason),
            });
        }
    }

    /// Confirms cancellation only once the background task has actually stopped.
    ///
    /// `Cancelled` is never reported from the operator's request alone: the join
    /// handle must have finished, or the escalation deadline must have expired and
    /// the task been force-terminated.
    fn settle_cancellation(&mut self) {
        if self.state.lifecycle != RunLifecycleState::Cancelling {
            return;
        }
        let settlement = self.active_task.as_ref().and_then(|task| {
            if task.handle.is_finished() {
                Some(false)
            } else {
                task.cancel_deadline
                    .is_some_and(|deadline| Instant::now() >= deadline)
                    .then_some(true)
            }
        });
        if let Some(escalated) = settlement {
            if let Some(task) = self.active_task.take() {
                task.handle.abort();
            }
            self.dispatch(AppAction::CancellationSettled { escalated });
        }
    }

    /// Drains a bounded number of diagnostic events and collects the run result.
    ///
    /// Events are reduced before the result is read, so a terminal event can move the
    /// lifecycle on before a closed result channel is judged to be an unexpected exit.
    fn drain_run(&mut self) {
        let Some(task) = &mut self.active_task else {
            return;
        };
        let mut events = Vec::new();
        for _ in 0..64 {
            match task.event_rx.try_recv() {
                Ok(ev) => events.push(ev),
                Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                    break;
                }
            }
        }
        let result = task.result_rx.try_recv();
        for ev in events {
            self.dispatch(AppAction::Diagnostic(Box::new(ev)));
        }
        // The task is released once its result channel has delivered or closed.
        match result {
            Ok(Ok(artefacts)) => {
                self.dispatch(AppAction::RunFinished(Box::new(artefacts)));
                self.active_task = None;
            }
            Ok(Err(err_msg)) => {
                self.dispatch(AppAction::RunFailed(err_msg.to_string()));
                self.active_task = None;
            }
            Err(mpsc::error::TryRecvError::Empty) => {}
            Err(mpsc::error::TryRecvError::Disconnected) => {
                if matches!(self.state.lifecycle, RunLifecycleState::Running) {
                    self.dispatch(AppAction::RunFailed(String::from(
                        "background diagnostic task terminated unexpectedly",
                    )));
                }
                self.active_task = None;
            }
        }
    }

    fn handle_event(&mut self, event: &Event) {
        match event {
            Event::Key(key) => {
                if let Some(user_action) = translate_key_event(*key, &self.state) {
                    self.dispatch(AppAction::User(user_action));
                }
            }
            Event::Resize(w, h) => self.dispatch(AppAction::Resize(*w, *h)),
            _ => {}
        }
    }
}

/// Runs either a non-billable reachability check or an explicit billable invocation probe.
fn spawn_connection_probe(
    spec: crate::config::ModelSpec,
    credential: Option<crate::credentials::SessionSecret>,
    billable: bool,
) -> PendingConnectionProbe {
    let (tx, rx) = mpsc::channel(1);
    let handle = tokio::spawn(async move {
        let (effective_spec, resolved) =
            crate::intelligence::resolve_scoped_credential_for_call(&spec, credential);
        let outcome = match resolved {
            Some(resolved) if billable => {
                crate::intelligence::test_model_invocation(&effective_spec, &resolved).await
            }
            Some(resolved) => {
                crate::intelligence::probe_connection(&effective_spec, &resolved).await
            }
            None => crate::intelligence::ConnectionOutcome::AuthenticationRejected,
        };
        // The receiver is dropped when the launcher closes or cancels; the result is then moot.
        let _ = tx.send(outcome).await;
    });
    PendingConnectionProbe { rx, handle }
}

/// Lists the provider's models on a background task and returns the result channel.
fn spawn_model_discovery(
    spec: crate::config::ModelSpec,
    credential: Option<crate::credentials::SessionSecret>,
) -> mpsc::Receiver<Result<Vec<String>, String>> {
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let (effective_spec, resolved) =
            crate::intelligence::resolve_scoped_credential_for_call(&spec, credential);
        let result = match resolved {
            Some(resolved) => crate::intelligence::discover_models(&effective_spec, &resolved)
                .await
                .map_err(|err| err.to_string()),
            None => Err("no credential is available for model discovery".to_owned()),
        };
        // The receiver is dropped when the launcher closes; the result is then moot.
        let _ = tx.send(result).await;
    });
    rx
}

/// The service the Runs view reads through, over the evidence directory of the session.
fn runs_service(evidence_dir: PathBuf) -> crate::application::LocalWorkbench {
    crate::application::LocalWorkbench::new(crate::application::WorkbenchConfig {
        evidence_dir,
        budget: crate::domain::ExecutionBudget::default(),
        policy: crate::config::PolicyConfig::default(),
    })
}

/// Lists the recorded runs on a background task. The reducer groups them by site.
fn spawn_read_sites(evidence_dir: PathBuf) -> mpsc::Receiver<AppAction> {
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let result = runs_service(evidence_dir)
            .runs(nzw_contracts::sites::RUNS_READ)
            .await
            .map_err(|err| err.to_string());
        let _ = tx.send(AppAction::SitesRead(result)).await;
    });
    rx
}

/// Reads one recorded run and its findings on a background task.
fn spawn_read_run(
    evidence_dir: PathBuf,
    run: nzw_contracts::workbench::RunRef,
) -> mpsc::Receiver<AppAction> {
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let result = read_saved_run(&runs_service(evidence_dir), &run)
            .await
            .map_err(|err| err.to_string());
        let _ = tx.send(AppAction::RunRead(result)).await;
    });
    rx
}

/// A recorded run in full with its findings worst first, or `None` when the store does not hold
/// it. The Runs view reads through this, and it reads what the desktop Workbench reads.
///
/// # Errors
///
/// Returns the service's reason when the evidence store cannot be read.
pub async fn read_saved_run(
    service: &crate::application::LocalWorkbench,
    run: &nzw_contracts::workbench::RunRef,
) -> Result<Option<Box<crate::tui::state::RunBrowse>>, crate::application::ServiceError> {
    let Some(detail) = service.run(run).await? else {
        return Ok(None);
    };
    let read = service
        .all_findings(run, nzw_contracts::export::EXPORT_FINDINGS)
        .await?;
    Ok(Some(Box::new(crate::tui::state::RunBrowse::new(
        detail,
        read.findings,
        read.truncated,
    ))))
}

fn spawn_background_run(
    run_id: RunId,
    spec: RunLaunchSpec,
    policy: TargetPolicy,
    budget: ExecutionBudget,
    objective: String,
    memory_dir: PathBuf,
    router: Arc<dyn crate::intelligence::ProviderRouter>,
) -> ActiveBackgroundTask {
    let (sink, event_rx) = diagnostic_event_channel(run_id);
    let (result_tx, result_rx) = mpsc::channel(1);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (operator_tx, operator_rx) = if spec.mode == DiagnosticRunMode::AgenticInvestigation {
        let (tx, rx) = mpsc::channel(64);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    let handle = tokio::spawn(async move {
        let outcome = Box::pin(execute_diagnostic_run_with_operator_rx(
            spec,
            policy,
            budget,
            objective,
            sink,
            cancel_rx,
            &memory_dir,
            router,
            operator_rx,
        ))
        .await;
        // The receiver is dropped when the operator quits mid-run; nobody is left to inform.
        let _ = Box::pin(result_tx.send(outcome)).await;
    });

    ActiveBackgroundTask {
        handle,
        event_rx,
        result_rx,
        cancel: cancel_tx,
        operator_tx,
        cancel_deadline: None,
    }
}

/// Executes a diagnostic run in the background and streams typed [`crate::events::DiagnosticEvent`]s.
///
/// # Errors
///
/// Returns an error string if target resolution or mandatory execution steps fail.
pub async fn execute_diagnostic_run(
    spec: RunLaunchSpec,
    policy: TargetPolicy,
    budget: ExecutionBudget,
    objective: String,
    sink: DiagnosticEventSink,
) -> Result<DiagnosticArtefacts, TuiError> {
    let (_cancel, cancel_rx) = watch::channel(false);
    let store = crate::credentials::SessionCredentialStore::new();
    let router: Arc<dyn crate::intelligence::ProviderRouter> = Arc::new(
        crate::intelligence::CachedProviderRouter::from_model_spec(
            &crate::config::ModelSpec {
                provider: spec.provider,
                model: if spec.model.trim().is_empty() {
                    "unspecified".to_owned()
                } else {
                    spec.model.clone()
                },
                base_url: None,
                api_key_env: None,
            },
            &store,
        )
        .unwrap_or_default(),
    );
    Box::pin(execute_diagnostic_run_cancellable(
        spec,
        policy,
        budget,
        objective,
        sink,
        cancel_rx,
        Path::new(crate::patrol::memory::DEFAULT_MEMORY_DIR),
        router,
    ))
    .await
}

/// Builds the provider router for a run from the Launcher choice, falling back to
/// the resolved configuration and the session credential store.
fn build_run_router(
    spec: &RunLaunchSpec,
    state: &AppState,
    config: Option<&crate::config::AppConfig>,
) -> Arc<dyn crate::intelligence::ProviderRouter> {
    let model = spec.model.trim();
    if let Some(config) = config {
        // A configuration file describes the whole brigade. The launcher only overrides
        // the Kommandant route, and only when the operator actually entered a model.
        let mut routing = config.models.clone();
        if !model.is_empty() {
            routing.kommandant = Some(
                routing
                    .resolve_for_dwarf(crate::brigade::DwarfId::Kommandant)
                    .with_model_override(spec.provider, model),
            );
        }
        return Arc::new(
            crate::intelligence::CachedProviderRouter::from_config_and_store(
                &routing,
                &state.credentials,
            ),
        );
    }
    if !model.is_empty() {
        let spec_model = crate::config::ModelSpec {
            provider: spec.provider,
            model: model.to_owned(),
            base_url: None,
            api_key_env: None,
        };
        if let Some(router) = crate::intelligence::CachedProviderRouter::from_model_spec(
            &spec_model,
            &state.credentials,
        ) {
            return Arc::new(router);
        }
    }
    Arc::new(crate::intelligence::EmptyProviderRouter)
}

/// Executes a diagnostic run with a cooperative cancellation token.
///
/// The runner checks the token at phase boundaries (before acquisition, before
/// analysis, before investigation and before patrol) and returns an error as soon
/// as cancellation is observed. Long-running collectors may therefore finish their
/// current bounded step before yielding; the runtime only reports `Cancelled` once
/// this future has returned and every guard has been dropped.
///
/// # Errors
///
/// Returns an error string if target resolution, mandatory execution steps fail, or
/// the operator cancels the run.
#[expect(
    clippy::too_many_arguments,
    reason = "Entry point mirrors the public run signature and adds cancellation context"
)]
pub async fn execute_diagnostic_run_cancellable(
    spec: RunLaunchSpec,
    policy: TargetPolicy,
    budget: ExecutionBudget,
    objective: String,
    sink: DiagnosticEventSink,
    cancel: watch::Receiver<bool>,
    memory_dir: &Path,
    router: Arc<dyn crate::intelligence::ProviderRouter>,
) -> Result<DiagnosticArtefacts, TuiError> {
    Box::pin(execute_diagnostic_run_with_operator_rx(
        spec, policy, budget, objective, sink, cancel, memory_dir, router, None,
    ))
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "Live operator control runner threads the optional bounded command channel"
)]
async fn execute_diagnostic_run_with_operator_rx(
    spec: RunLaunchSpec,
    policy: TargetPolicy,
    budget: ExecutionBudget,
    objective: String,
    sink: DiagnosticEventSink,
    cancel: watch::Receiver<bool>,
    memory_dir: &Path,
    router: Arc<dyn crate::intelligence::ProviderRouter>,
    operator_rx: Option<mpsc::Receiver<investigation::OperatorCommand>>,
) -> Result<DiagnosticArtefacts, TuiError> {
    let start = Instant::now();
    let target_str = spec.target.as_str().to_owned();
    let target = AuditTarget::parse(&target_str, policy).map_err(TuiError::TargetBlocked)?;

    sink.emit(
        EventContext::new().with_target(&target_str),
        DiagnosticEventPayload::RunStarted {
            mode: spec.mode,
            target: target_str.clone(),
        },
    );

    let ctx = RunContext {
        start,
        target_str: &target_str,
        policy,
        sink: &sink,
        cancel: &cancel,
    };
    match spec.mode {
        DiagnosticRunMode::DeterministicCheck | DiagnosticRunMode::OfflineExploration => {
            run_deterministic_check(&ctx, &target, &spec, budget).await
        }
        DiagnosticRunMode::ReconnaissanceCrawl => {
            let request = CrawlRequest {
                target,
                target_str,
                max_pages: spec.max_pages,
                max_depth: spec.max_depth,
                evidence_dir: spec.evidence_dir.clone(),
                policy,
                budget,
                enable_browser: spec.enable_browser,
            };
            Box::pin(run_reconnaissance_crawl(request, start, &cancel, &sink)).await
        }
        DiagnosticRunMode::AgenticInvestigation => {
            run_agentic_investigation(
                &ctx,
                target,
                objective,
                router.as_ref(),
                &spec.evidence_dir,
                operator_rx,
            )
            .await
        }
        DiagnosticRunMode::AutonomousPatrol => {
            Box::pin(run_autonomous_patrol(
                &ctx, target, &spec, budget, memory_dir,
            ))
            .await
        }
    }
}

/// What every run mode shares: timing, identity, policy, event sink and cancellation.
#[derive(Clone, Copy)]
struct RunContext<'a> {
    start: Instant,
    target_str: &'a str,
    policy: TargetPolicy,
    sink: &'a DiagnosticEventSink,
    cancel: &'a watch::Receiver<bool>,
}

/// One deterministic acquisition and analysis pass, cancellable between the two stages.
async fn run_deterministic_check(
    ctx: &RunContext<'_>,
    target: &AuditTarget,
    spec: &RunLaunchSpec,
    budget: ExecutionBudget,
) -> Result<DiagnosticArtefacts, TuiError> {
    let RunContext {
        start,
        target_str,
        policy,
        sink,
        cancel,
    } = *ctx;
    if *cancel.borrow() {
        return Err(TuiError::Cancelled {
            stage: "acquisition",
        });
    }
    // One absolute deadline covers collection and evidence retention; the audit gets the budget
    // minus a small reserve so retention still fits inside it, as in `nzw check`.
    let run_deadline = crate::orchestration::RunDeadline::start(budget.audit_timeout);
    let budget = ExecutionBudget {
        audit_timeout: run_deadline.work_budget(),
        ..budget
    };
    // The workbench runs the same audit as `nzw check`: one deadline across collection,
    // instruments, origin probes and analysis.
    let requested_instruments = [
        (
            spec.enable_browser,
            crate::adapters::DiagnosticInstrument::Browser,
        ),
        (
            spec.enable_lighthouse,
            crate::adapters::DiagnosticInstrument::Lighthouse,
        ),
        (spec.enable_axe, crate::adapters::DiagnosticInstrument::Axe),
    ]
    .into_iter()
    .filter_map(|(enabled, instrument)| enabled.then_some(instrument))
    .collect();
    let crate::orchestration::CheckExecution {
        snapshot,
        mut report,
        cancelled,
    } = crate::orchestration::execute_check_observed(
        &crate::orchestration::CheckExecutionRequest {
            target: target.clone(),
            budget,
            policy,
            caa_doh_endpoint: None,
            requested_instruments,
            auto_instruments: false,
            check_external: false,
            user_agent_comparison: false,
        },
        sink,
        &crate::cancellation::CancellationSignal::from_receiver(cancel.clone()),
    )
    .await;
    if cancelled {
        return Err(TuiError::Cancelled { stage: "analysis" });
    }
    let stored = retention::retain_check(
        &spec.evidence_dir,
        &mut report,
        run_deadline.absolute(),
        sink,
    )
    .await;
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let total_findings = report.summary.critical_findings
        + report.summary.high_findings
        + report.summary.medium_findings
        + report.summary.low_findings
        + report.summary.info_findings;
    let summary =
        format!("Completed deterministic check with {total_findings} findings in {elapsed_ms} ms");
    sink.emit(
        EventContext::new().with_target(target_str),
        match &stored {
            Ok(()) => DiagnosticEventPayload::RunCompleted { summary },
            Err(error) => DiagnosticEventPayload::RunPartiallyCompleted {
                reason: format!("{summary}, but the evidence was not retained: {error}"),
            },
        },
    );

    Ok(DiagnosticArtefacts {
        target: target_str.to_owned(),
        mode: DiagnosticRunMode::DeterministicCheck,
        snapshot: Some(snapshot),
        audit_report: Some(report),
        investigation_report: None,
        patrol_report: None,
        crawl_summary: None,
        history_reports: Vec::new(),
        regression_report: None,
        elapsed_ms,
    })
}

/// `KommandantZwerg` investigation; refuses to start without a configured model.
async fn run_agentic_investigation(
    ctx: &RunContext<'_>,
    target: AuditTarget,
    objective: String,
    router: &dyn crate::intelligence::ProviderRouter,
    evidence_dir: &Path,
    operator_rx: Option<mpsc::Receiver<investigation::OperatorCommand>>,
) -> Result<DiagnosticArtefacts, TuiError> {
    let RunContext {
        start,
        target_str,
        policy,
        sink,
        cancel,
    } = *ctx;
    if *cancel.borrow() {
        return Err(TuiError::Cancelled {
            stage: "investigation",
        });
    }
    if router
        .resolve_for_dwarf(crate::brigade::DwarfId::Kommandant)
        .is_none()
    {
        return Err(TuiError::NoInvestigationModel);
    }
    let backend = Arc::new(LiveDiagnosticBackend);
    // One absolute deadline covers the investigation and its evidence retention.
    let run_deadline =
        crate::orchestration::RunDeadline::start(InvestigationBudget::default().max_duration);
    let inv_budget = InvestigationBudget {
        max_duration: run_deadline.work_budget(),
        ..InvestigationBudget::default()
    };
    let mut inv_report = if let Some(rx) = operator_rx {
        Box::pin(investigation::run_investigation_with_operator_rx(
            target,
            objective,
            policy,
            inv_budget,
            backend,
            router,
            Vec::new(),
            sink,
            &crate::cancellation::CancellationSignal::from_receiver(cancel.clone()),
            rx,
        ))
        .await
    } else {
        Box::pin(investigation::run_investigation_cancellable(
            target,
            objective,
            policy,
            inv_budget,
            backend,
            router,
            Vec::new(),
            sink,
            &crate::cancellation::CancellationSignal::from_receiver(cancel.clone()),
        ))
        .await
    };
    if inv_report.state == investigation::InvestigationState::Cancelled || *cancel.borrow() {
        return Err(TuiError::Cancelled {
            stage: "investigation",
        });
    }
    if let Err(error) = retention::retain_investigation(
        evidence_dir,
        &mut inv_report,
        run_deadline.absolute(),
        sink,
    )
    .await
    {
        sink.emit(
            EventContext::new().with_target(target_str),
            DiagnosticEventPayload::RunPartiallyCompleted {
                reason: format!("the evidence was not retained: {error}"),
            },
        );
    }

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(DiagnosticArtefacts {
        target: target_str.to_owned(),
        mode: DiagnosticRunMode::AgenticInvestigation,
        snapshot: inv_report.snapshot.clone(),
        audit_report: inv_report.initial_report.clone(),
        investigation_report: Some(inv_report),
        patrol_report: None,
        crawl_summary: None,
        history_reports: Vec::new(),
        regression_report: None,
        elapsed_ms,
    })
}

/// Reports what a patrol observed besides its findings: memory limitations and the pages it saw.
fn emit_patrol_observations(target_str: &str, report: &PatrolReport, sink: &DiagnosticEventSink) {
    for limitation in [
        report.memory_load_error.as_deref(),
        report.memory_save_error.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        sink.emit(
            EventContext::new().with_target(target_str),
            DiagnosticEventPayload::Warning {
                message: format!("patrol memory unavailable: {limitation}"),
            },
        );
    }

    for url in &report.application_map.discovered_urls {
        sink.emit(
            EventContext::new()
                .with_target(target_str)
                .with_page(url.as_str()),
            DiagnosticEventPayload::TargetDiscovered {
                url: url.clone(),
                source: String::from("patrol"),
                depth: 0,
                status: String::from("completed"),
            },
        );
    }
}

/// Autonomous patrol with institutional memory in `memory_dir`.
async fn run_autonomous_patrol(
    ctx: &RunContext<'_>,
    target: AuditTarget,
    spec: &RunLaunchSpec,
    budget: ExecutionBudget,
    memory_dir: &Path,
) -> Result<DiagnosticArtefacts, TuiError> {
    let RunContext {
        start,
        target_str,
        policy,
        sink,
        cancel,
    } = *ctx;
    if *cancel.borrow() {
        return Err(TuiError::Cancelled { stage: "patrol" });
    }
    sink.emit(
        EventContext::new()
            .with_target(target_str)
            .with_collector(CollectorId::Http),
        DiagnosticEventPayload::CollectionStarted {
            collector: CollectorId::Http,
        },
    );
    let patrol_budget = PatrolBudget {
        enable_level2: spec.enable_browser,
        ..PatrolBudget::default()
    };
    // One absolute deadline covers the patrol and its evidence retention.
    let run_deadline = crate::orchestration::RunDeadline::start(budget.audit_timeout);
    let budget = ExecutionBudget {
        audit_timeout: run_deadline.work_budget(),
        ..budget
    };
    let backend: Arc<dyn investigation::DiagnosticBackend> = Arc::new(LiveDiagnosticBackend);
    let mut patrol_report = Box::pin(patrol::run_patrol_with_router_cancellable(
        target,
        policy,
        budget,
        patrol_budget,
        Some(memory_dir),
        None,
        backend,
        &crate::cancellation::CancellationSignal::from_receiver(cancel.clone()),
    ))
    .await;
    if patrol_report.cancelled || *cancel.borrow() {
        return Err(TuiError::Cancelled { stage: "patrol" });
    }
    let stored = retention::retain_patrol(
        &spec.evidence_dir,
        &mut patrol_report,
        run_deadline.absolute(),
        sink,
    )
    .await;

    emit_patrol_observations(target_str, &patrol_report, sink);

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let first_inv = patrol_report.investigation.clone();
    let first_audit = first_inv
        .as_ref()
        .and_then(|inv| inv.initial_report.clone());
    let total_findings = first_audit
        .as_ref()
        .map_or(patrol_report.anomalies.len(), |r| {
            r.summary.critical_findings
                + r.summary.high_findings
                + r.summary.medium_findings
                + r.summary.low_findings
                + r.summary.info_findings
        });

    let summary =
        format!("Completed autonomous patrol with {total_findings} findings in {elapsed_ms} ms");
    sink.emit(
        EventContext::new().with_target(target_str),
        match &stored {
            Ok(()) => DiagnosticEventPayload::RunCompleted { summary },
            Err(error) => DiagnosticEventPayload::RunPartiallyCompleted {
                reason: format!("{summary}, but the evidence was not retained: {error}"),
            },
        },
    );

    Ok(DiagnosticArtefacts {
        target: target_str.to_owned(),
        mode: DiagnosticRunMode::AutonomousPatrol,
        snapshot: None,
        audit_report: first_audit,
        investigation_report: first_inv,
        patrol_report: Some(patrol_report),
        crawl_summary: None,
        history_reports: Vec::new(),
        regression_report: None,
        elapsed_ms,
    })
}

/// Lower-case crawl status label understood by the workbench reducer.
const fn status_label(status: crate::discovery::PageCrawlStatus) -> &'static str {
    use crate::discovery::PageCrawlStatus;
    match status {
        PageCrawlStatus::Investigated => "investigated",
        PageCrawlStatus::PartiallyInvestigated => "partial",
        PageCrawlStatus::ReusedEvidence => "reused",
        PageCrawlStatus::SkippedBudget | PageCrawlStatus::Excluded => "skipped",
        PageCrawlStatus::Unreachable => "failed",
        PageCrawlStatus::Unknown => "unknown",
    }
}
