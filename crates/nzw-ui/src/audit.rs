//! Starting an audit, following it and stopping it.
//!
//! The form turns what an operator typed into a [`RunRequest`] or says why it cannot, and
//! [`AuditProgress`] folds the run's events into what the screen shows. Both are plain data and
//! plain functions, so they are tested without a window. The host starts the run and feeds the
//! events back; nothing here runs the engine.

use dioxus::prelude::*;
use nzw_contracts::run_lifecycle::RunLifecycleState;
use nzw_contracts::workbench::{CheckRequest, RunEvent, RunRequest, RunSummaryView, ScanRequest};

use crate::VerdictBadge;
use crate::components::{Button, Panel, TextInput};
use crate::icons::IconName;
use crate::overview::acceptance_label;

/// The largest page budget the form accepts.
pub const MAX_PAGES_LIMIT: usize = 10_000;

/// The deepest link depth the form accepts.
pub const MAX_DEPTH_LIMIT: usize = 20;

/// How many warnings the screen keeps, newest last.
const WARNINGS_KEPT: usize = 8;

/// What kind of audit to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RunKind {
    /// Crawl an application.
    #[default]
    Scan,
    /// Audit one page.
    Check,
}

impl RunKind {
    /// Both kinds, in the order the form lists them.
    pub const ALL: [Self; 2] = [Self::Scan, Self::Check];

    /// The words on the form.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Scan => "Scan an application",
            Self::Check => "Check one page",
        }
    }
}

/// What the operator has typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditForm {
    /// The target address.
    pub url: String,
    /// What to run.
    pub kind: RunKind,
    /// Page budget, as typed.
    pub max_pages: String,
    /// Link depth budget, as typed.
    pub max_depth: String,
    /// Whether loopback and private addresses may be audited.
    pub allow_private: bool,
}

impl Default for AuditForm {
    fn default() -> Self {
        Self {
            url: String::new(),
            kind: RunKind::default(),
            max_pages: "50".to_owned(),
            max_depth: "2".to_owned(),
            allow_private: false,
        }
    }
}

/// The request the form describes, or why it cannot start a run. The engine still validates
/// the target; this only refuses what can be refused without it.
///
/// # Errors
///
/// Returns a sentence an operator can act on.
pub fn build_request(form: &AuditForm) -> Result<RunRequest, String> {
    let url = form.url.trim();
    if url.is_empty() {
        return Err("Enter the address to audit.".to_owned());
    }
    match form.kind {
        RunKind::Check => Ok(RunRequest::Check(CheckRequest {
            url: url.to_owned(),
            allow_private: form.allow_private,
        })),
        RunKind::Scan => {
            let max_pages = bounded(&form.max_pages, 1, MAX_PAGES_LIMIT, "The page budget")?;
            let max_depth = bounded(&form.max_depth, 0, MAX_DEPTH_LIMIT, "The depth budget")?;
            Ok(RunRequest::Scan(ScanRequest {
                url: url.to_owned(),
                max_pages,
                max_depth,
                allow_private: form.allow_private,
            }))
        }
    }
}

fn bounded(text: &str, min: usize, max: usize, name: &str) -> Result<usize, String> {
    match text.trim().parse::<usize>() {
        Ok(value) if (min..=max).contains(&value) => Ok(value),
        _ => Err(format!(
            "{name} must be a whole number from {min} to {max}."
        )),
    }
}

/// The words for a lifecycle state.
#[must_use]
pub const fn lifecycle_label(state: RunLifecycleState) -> &'static str {
    match state {
        RunLifecycleState::Idle => "Idle",
        RunLifecycleState::Configuring => "Configuring",
        RunLifecycleState::Running => "Running",
        RunLifecycleState::Cancelling => "Cancelling",
        RunLifecycleState::Completed => "Completed",
        RunLifecycleState::Partial => "Completed with gaps",
        RunLifecycleState::Failed => "Failed",
        RunLifecycleState::Cancelled => "Cancelled",
        RunLifecycleState::TerminationEscalated => "Force-stopped",
    }
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finished {
    /// The recorded run, when it was recorded.
    pub run: Option<RunSummaryView>,
    /// Why it did not complete, when it did not.
    pub error: Option<String>,
}

/// What the audit screen shows about the current or the last run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditProgress {
    /// Where the run is. `None` before any run.
    pub lifecycle: Option<RunLifecycleState>,
    /// Units completed so far.
    pub completed: usize,
    /// Total units, when the run knows a bound.
    pub total: Option<usize>,
    /// The latest unit.
    pub detail: String,
    /// What an operator should know that did not stop the run.
    pub warnings: Vec<String>,
    /// How the run ended, once it has.
    pub finished: Option<Finished>,
    /// Why a run could not even start.
    pub refusal: Option<String>,
}

impl AuditProgress {
    /// A screen that has not run anything.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears the previous run, ready for the next.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Records that the run was refused before it started.
    pub fn refuse(&mut self, reason: String) {
        self.reset();
        self.refusal = Some(reason);
    }

    /// Folds one event into the screen's state.
    pub fn apply(&mut self, event: &RunEvent) {
        match event {
            RunEvent::Lifecycle { state } => self.lifecycle = Some(*state),
            RunEvent::Progress {
                completed,
                total,
                detail,
            } => {
                self.completed = *completed;
                self.total = *total;
                detail.clone_into(&mut self.detail);
            }
            RunEvent::Warning { message } => {
                if self.warnings.len() == WARNINGS_KEPT {
                    self.warnings.remove(0);
                }
                self.warnings.push(message.clone());
            }
            RunEvent::Finished { run, error } => {
                self.finished = Some(Finished {
                    run: run.clone(),
                    error: error.clone(),
                });
            }
        }
    }

    /// Whether a run is under way, including while it shuts down.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.finished.is_none() && self.lifecycle.is_some_and(RunLifecycleState::is_active)
    }

    /// Whether a cancellation request would take effect now.
    #[must_use]
    pub fn can_cancel(&self) -> bool {
        self.finished.is_none() && self.lifecycle.is_some_and(RunLifecycleState::can_cancel)
    }

    /// One line on how far the run has got.
    #[must_use]
    pub fn progress_line(&self) -> Option<String> {
        if self.completed == 0 && self.detail.is_empty() {
            return None;
        }
        Some(match self.total {
            Some(total) => format!("{} of {total}: {}", self.completed, self.detail),
            None => format!("{} done: {}", self.completed, self.detail),
        })
    }

    /// What to tell the operator about the end of the run.
    #[must_use]
    pub fn outcome_line(&self) -> Option<String> {
        let finished = self.finished.as_ref()?;
        Some(match (&finished.run, &finished.error, self.lifecycle) {
            (Some(run), None, _) => {
                format!("Recorded as {}.", run.run.as_str())
            }
            (None, None, Some(RunLifecycleState::Cancelled)) => {
                "Cancelled. Nothing was recorded.".to_owned()
            }
            (None, None, _) => "The run ended and nothing was recorded.".to_owned(),
            (_, Some(error), _) => format!("The run was not recorded: {error}"),
        })
    }
}

/// The audit screen: the form, the progress of the current run and the way it ended.
#[component]
pub fn AuditWorkbench(
    progress: AuditProgress,
    onstart: EventHandler<RunRequest>,
    oncancel: EventHandler<()>,
) -> Element {
    let mut form = use_signal(AuditForm::default);
    let mut problem = use_signal(|| None::<String>);
    let running = progress.is_running();
    let scan = form().kind == RunKind::Scan;
    rsx! {
        Panel { title: "Start an audit".to_owned(),
            div { class: "nzw-form",
                TextInput {
                    id: "audit-url".to_owned(),
                    label: "Address".to_owned(),
                    value: form().url,
                    placeholder: "https://example.org/".to_owned(),
                    oninput: move |value| form.write().url = value,
                }
                div { class: "nzw-form-row",
                    fieldset { class: "nzw-choice",
                        legend { "What to run" }
                        for kind in RunKind::ALL {
                            label { key: "{kind.label()}",
                                input {
                                    r#type: "radio",
                                    name: "audit-kind",
                                    checked: form().kind == kind,
                                    onchange: move |_| form.write().kind = kind,
                                }
                                " {kind.label()}"
                            }
                        }
                    }
                    if scan {
                        TextInput {
                            id: "audit-pages".to_owned(),
                            label: "Page budget".to_owned(),
                            value: form().max_pages,
                            oninput: move |value| form.write().max_pages = value,
                        }
                        TextInput {
                            id: "audit-depth".to_owned(),
                            label: "Link depth".to_owned(),
                            value: form().max_depth,
                            oninput: move |value| form.write().max_depth = value,
                        }
                    }
                }
                label {
                    input {
                        r#type: "checkbox",
                        checked: form().allow_private,
                        onchange: move |event| form.write().allow_private = event.checked(),
                    }
                    " Allow loopback and private addresses"
                }
                if let Some(reason) = problem() {
                    p { class: "nzw-notice", role: "alert", "{reason}" }
                }
                if let Some(reason) = progress.refusal.clone() {
                    p { class: "nzw-notice", role: "alert", "{reason}" }
                }
                div { class: "nzw-actions",
                    Button {
                        label: "Start".to_owned(),
                        icon: IconName::Play,
                        disabled: running,
                        onclick: move |()| match build_request(&form()) {
                            Ok(request) => {
                                problem.set(None);
                                onstart.call(request);
                            }
                            Err(reason) => problem.set(Some(reason)),
                        },
                    }
                    Button {
                        label: "Cancel".to_owned(),
                        icon: IconName::Square,
                        disabled: !progress.can_cancel(),
                        onclick: move |()| oncancel.call(()),
                    }
                }
            }
        }
        {run_panel(&progress)}
    }
}

fn run_panel(progress: &AuditProgress) -> Element {
    let Some(state) = progress.lifecycle else {
        return rsx! {};
    };
    let line = progress.progress_line();
    let outcome = progress.outcome_line();
    let recorded = progress
        .finished
        .as_ref()
        .and_then(|finished| finished.run.as_ref());
    rsx! {
        Panel { title: "Run".to_owned(),
            p { role: "status", "{lifecycle_label(state)}" }
            if let Some(line) = line {
                p { "{line}" }
            }
            if !progress.warnings.is_empty() {
                ul { class: "nzw-notice",
                    for (index, warning) in progress.warnings.iter().enumerate() {
                        li { key: "{index}", "{warning}" }
                    }
                }
            }
            if let Some(outcome) = outcome {
                p { "{outcome}" }
            }
            if let Some(run) = recorded {
                dl { class: "nzw-facts",
                    dt { "Overall verdict" }
                    dd {
                        match run.overall {
                            Some(verdict) => rsx! {
                                VerdictBadge { verdict }
                            },
                            None => rsx! { "Recorded without verdicts." },
                        }
                    }
                    dt { "Policy outcome" }
                    dd {
                        match run.acceptance {
                            Some(outcome) => rsx! { "{acceptance_label(outcome)}" },
                            None => rsx! { "No policy was evaluated." },
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::verdict::{AcceptanceOutcome, DomainVerdict};
    use nzw_contracts::workbench::RunRef;

    fn form(url: &str) -> AuditForm {
        AuditForm {
            url: url.to_owned(),
            ..AuditForm::default()
        }
    }

    #[test]
    fn a_form_without_an_address_cannot_start() {
        assert_eq!(
            build_request(&form("   ")),
            Err("Enter the address to audit.".to_owned())
        );
    }

    #[test]
    fn a_scan_carries_the_budgets_that_were_typed() {
        let mut typed = form(" https://example.org/ ");
        typed.max_pages = "120".to_owned();
        typed.max_depth = "3".to_owned();
        typed.allow_private = true;
        assert_eq!(
            build_request(&typed),
            Ok(RunRequest::Scan(ScanRequest {
                url: "https://example.org/".to_owned(),
                max_pages: 120,
                max_depth: 3,
                allow_private: true,
            }))
        );
    }

    #[test]
    fn a_check_ignores_the_scan_budgets() {
        let mut typed = form("https://example.org/");
        typed.kind = RunKind::Check;
        typed.max_pages = "not a number".to_owned();
        assert_eq!(
            build_request(&typed),
            Ok(RunRequest::Check(CheckRequest {
                url: "https://example.org/".to_owned(),
                allow_private: false,
            }))
        );
    }

    #[test]
    fn budgets_outside_their_range_are_refused_with_the_range() {
        for (pages, depth, complaint) in [
            (
                "0",
                "2",
                "The page budget must be a whole number from 1 to 10000.",
            ),
            (
                "10001",
                "2",
                "The page budget must be a whole number from 1 to 10000.",
            ),
            (
                "abc",
                "2",
                "The page budget must be a whole number from 1 to 10000.",
            ),
            (
                "10",
                "21",
                "The depth budget must be a whole number from 0 to 20.",
            ),
            (
                "10",
                "-1",
                "The depth budget must be a whole number from 0 to 20.",
            ),
        ] {
            let mut typed = form("https://example.org/");
            typed.max_pages = pages.to_owned();
            typed.max_depth = depth.to_owned();
            assert_eq!(
                build_request(&typed),
                Err(complaint.to_owned()),
                "{pages}/{depth}"
            );
        }
        let mut edge = form("https://example.org/");
        edge.max_pages = "10000".to_owned();
        edge.max_depth = "0".to_owned();
        assert!(
            build_request(&edge).is_ok(),
            "the bounds themselves are allowed"
        );
    }

    fn lifecycle(state: RunLifecycleState) -> RunEvent {
        RunEvent::Lifecycle { state }
    }

    #[test]
    fn a_run_is_followed_from_start_to_a_recorded_end() {
        let mut progress = AuditProgress::new();
        assert!(!progress.is_running() && !progress.can_cancel());

        progress.apply(&lifecycle(RunLifecycleState::Running));
        assert!(progress.is_running() && progress.can_cancel());
        progress.apply(&RunEvent::Progress {
            completed: 3,
            total: Some(10),
            detail: "http://example.test/a".to_owned(),
        });
        assert_eq!(
            progress.progress_line().as_deref(),
            Some("3 of 10: http://example.test/a")
        );

        let run = RunSummaryView {
            run: RunRef("app-scan-1".to_owned()),
            application: "http://example.test/".to_owned(),
            seed_url: "http://example.test/".to_owned(),
            recorded_at_unix_secs: 1,
            complete: true,
            discovered_urls: 3,
            overall: Some(DomainVerdict::Fail),
            acceptance: Some(AcceptanceOutcome::Fail),
        };
        progress.apply(&lifecycle(RunLifecycleState::Completed));
        progress.apply(&RunEvent::Finished {
            run: Some(run),
            error: None,
        });
        assert!(!progress.is_running() && !progress.can_cancel());
        assert_eq!(
            progress.outcome_line().as_deref(),
            Some("Recorded as app-scan-1.")
        );
    }

    #[test]
    fn a_cancel_request_stops_offering_a_second_cancel() {
        let mut progress = AuditProgress::new();
        progress.apply(&lifecycle(RunLifecycleState::Running));
        progress.apply(&lifecycle(RunLifecycleState::Cancelling));
        assert!(progress.is_running(), "it is still shutting down");
        assert!(!progress.can_cancel(), "it is already cancelling");
    }

    #[test]
    fn a_cancelled_run_says_nothing_was_recorded() {
        let mut progress = AuditProgress::new();
        progress.apply(&lifecycle(RunLifecycleState::Running));
        progress.apply(&lifecycle(RunLifecycleState::Cancelled));
        progress.apply(&RunEvent::Finished {
            run: None,
            error: None,
        });
        assert_eq!(
            progress.outcome_line().as_deref(),
            Some("Cancelled. Nothing was recorded.")
        );
    }

    #[test]
    fn a_run_that_could_not_be_recorded_gives_its_reason() {
        let mut progress = AuditProgress::new();
        progress.apply(&lifecycle(RunLifecycleState::Partial));
        progress.apply(&RunEvent::Finished {
            run: None,
            error: Some("the scan was not recorded: disk full".to_owned()),
        });
        assert_eq!(
            progress.outcome_line().as_deref(),
            Some("The run was not recorded: the scan was not recorded: disk full")
        );
    }

    #[test]
    fn warnings_are_kept_newest_last_and_bounded() {
        let mut progress = AuditProgress::new();
        for index in 0..12 {
            progress.apply(&RunEvent::Warning {
                message: format!("w{index}"),
            });
        }
        assert_eq!(progress.warnings.len(), WARNINGS_KEPT);
        assert_eq!(progress.warnings.first().map(String::as_str), Some("w4"));
        assert_eq!(progress.warnings.last().map(String::as_str), Some("w11"));
    }

    #[test]
    fn a_refused_run_clears_the_previous_one_and_keeps_the_reason() {
        let mut progress = AuditProgress::new();
        progress.apply(&lifecycle(RunLifecycleState::Completed));
        progress.refuse("target refused: private address".to_owned());
        assert_eq!(progress.lifecycle, None);
        assert_eq!(
            progress.refusal.as_deref(),
            Some("target refused: private address")
        );
        progress.reset();
        assert_eq!(progress, AuditProgress::default());
    }

    #[test]
    fn every_lifecycle_state_has_its_own_words() {
        use RunLifecycleState::{
            Cancelled, Cancelling, Completed, Configuring, Failed, Idle, Partial, Running,
            TerminationEscalated,
        };
        let labels: std::collections::BTreeSet<_> = [
            Idle,
            Configuring,
            Running,
            Cancelling,
            Completed,
            Partial,
            Failed,
            Cancelled,
            TerminationEscalated,
        ]
        .map(lifecycle_label)
        .into();
        assert_eq!(labels.len(), 9);
    }

    fn render(progress: AuditProgress) -> String {
        fn app(progress: AuditProgress) -> Element {
            rsx! { AuditWorkbench { progress, onstart: |_| {}, oncancel: |()| {} } }
        }
        let mut dom = VirtualDom::new_with_props(app, progress);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    /// Whether the button with this label is disabled, or `None` when there is no such button.
    fn is_disabled(html: &str, label: &str) -> Option<bool> {
        let end = html.find(&format!("</svg>{label}</button>"))?;
        let start = html[..end].rfind("<button")?;
        Some(html[start..end].contains("disabled"))
    }

    #[test]
    fn the_idle_screen_offers_start_and_cannot_cancel() {
        let html = render(AuditProgress::new());
        assert!(
            html.contains("Start an audit") && html.contains("Address"),
            "{html}"
        );
        assert!(
            html.contains("Scan an application") && html.contains("Check one page"),
            "{html}"
        );
        assert!(
            html.contains("Allow loopback and private addresses"),
            "{html}"
        );
        assert!(
            is_disabled(&html, "Start") == Some(false),
            "Start is available: {html}"
        );
        assert!(
            is_disabled(&html, "Cancel") == Some(true),
            "nothing to cancel: {html}"
        );
        assert!(!html.contains(">Run<"), "no run panel before a run: {html}");
    }

    #[test]
    fn a_running_screen_blocks_a_second_start_and_shows_progress() {
        let mut progress = AuditProgress::new();
        progress.apply(&lifecycle(RunLifecycleState::Running));
        progress.apply(&RunEvent::Progress {
            completed: 4,
            total: Some(50),
            detail: "http://example.test/x".to_owned(),
        });
        progress.apply(&RunEvent::Warning {
            message: "checkpoint store unavailable".to_owned(),
        });
        let html = render(progress);
        assert!(html.contains("Running"), "{html}");
        assert!(html.contains("4 of 50: http://example.test/x"), "{html}");
        assert!(html.contains("checkpoint store unavailable"), "{html}");
        assert!(
            is_disabled(&html, "Start") == Some(true),
            "no second run: {html}"
        );
        assert!(
            is_disabled(&html, "Cancel") == Some(false),
            "cancel is offered: {html}"
        );
    }

    #[test]
    fn a_refusal_is_shown_as_an_alert() {
        let mut progress = AuditProgress::new();
        progress.refuse("target refused: private address".to_owned());
        let html = render(progress);
        assert!(
            html.contains("role=\"alert\"") && html.contains("target refused"),
            "{html}"
        );
    }

    #[test]
    fn a_recorded_run_shows_its_verdict_in_words() {
        let mut progress = AuditProgress::new();
        progress.apply(&lifecycle(RunLifecycleState::Completed));
        progress.apply(&RunEvent::Finished {
            run: Some(RunSummaryView {
                run: RunRef("app-scan-9".to_owned()),
                application: "a".to_owned(),
                seed_url: "a".to_owned(),
                recorded_at_unix_secs: 1,
                complete: true,
                discovered_urls: 1,
                overall: Some(DomainVerdict::ExecutionError),
                acceptance: Some(AcceptanceOutcome::Error),
            }),
            error: None,
        });
        let html = render(progress);
        assert!(html.contains("Recorded as app-scan-9."), "{html}");
        assert!(html.contains("Execution error"), "{html}");
        assert!(html.contains("verdict-execution-error"), "{html}");
    }
}
