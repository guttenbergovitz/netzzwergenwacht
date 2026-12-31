//! Pure state reducer for Zwergenleitstand (`(AppState, AppAction) -> Vec<AppEffect>`).
//!
//! All state transitions are deterministic and free of I/O so they can be
//! verified in unit tests without spawning a terminal or network tasks.

use std::path::PathBuf;

use crate::brigade::DwarfId;
use crate::config::{ModelSpec, ProviderKind};
use crate::credentials::CredentialScope;
use crate::domain::AuditTarget;
use crate::events::{CollectorId, DiagnosticEvent, DiagnosticEventPayload, DiagnosticRunMode};
use crate::intelligence::ConnectionOutcome;
use crate::investigation::HypothesisStatus;
use crate::investigation::evidence_query::PAGE_SIZE;
use crate::run_lifecycle::LifecycleEvent;
use crate::tui::action::{AppAction, AppEffect, RunLaunchSpec, UserAction};
use crate::tui::sanitize::{sanitize_line, sanitize_url_for_display};
use crate::tui::state::{
    AppState, HypothesisRow, LauncherField, RunLifecycleState, TargetInspectionState,
    TargetSurfaceRow, ToolActivityRow, WorkbenchView,
};
use crate::tui::theme::{GlyphSet, OperationalStatus, Theme, ThemeMode};

/// Applies a single [`AppAction`] to [`AppState`] and returns any requested [`AppEffect`]s.
pub fn reduce(state: &mut AppState, action: AppAction) -> Vec<AppEffect> {
    match action {
        AppAction::User(user_action) => reduce_user_action(state, user_action),
        AppAction::Resize(width, height) => {
            state.terminal_width = width;
            state.terminal_height = height;
            Vec::new()
        }
        AppAction::Tick => {
            if matches!(
                state.lifecycle,
                RunLifecycleState::Running | RunLifecycleState::Cancelling
            ) {
                state.system_metrics.elapsed_ms =
                    state.system_metrics.elapsed_ms.saturating_add(100);
            }
            Vec::new()
        }
        AppAction::Diagnostic(event) => {
            reduce_diagnostic_event(state, *event);
            Vec::new()
        }
        AppAction::RunFinished(artefacts) => {
            state.ingest_artefacts(*artefacts);
            state.status_message = format!(
                "Diagnostic run completed for {} ({} finding(s)). Press 4 for Findings or 5 for Evidence.",
                state.target_url,
                state.findings.len()
            );
            Vec::new()
        }
        AppAction::RunFailed(err) => {
            let clean = sanitize_line(&err, 140);
            state.lifecycle = state.lifecycle.on(LifecycleEvent::Failed);
            state.push_activity(&format!("Run failed: {clean}"));
            state.status_message = format!("Diagnostic run failed: {clean}");
            Vec::new()
        }
        AppAction::SitesRead(_) | AppAction::RunRead(_) => reduce_store_read(state, action),
        AppAction::CancellationSettled { escalated } => {
            state.lifecycle = state
                .lifecycle
                .on(LifecycleEvent::CancellationSettled { escalated });
            if escalated {
                state.push_activity(
                    "Cancellation deadline exceeded; background task force-terminated.",
                );
                state.status_message = String::from(
                    "Cancellation escalated: task cleanup did not confirm before the deadline.",
                );
            } else {
                state.push_activity("Run cancelled; background task and child processes stopped.");
                state.status_message = String::from("Run cancelled.");
            }
            Vec::new()
        }
        AppAction::ModelsDiscovered(models) => {
            let count = models.len();
            state.launcher.discovered_models = models;
            if state.launcher.model_input.trim().is_empty()
                && let Some(first) = state.launcher.discovered_models.first()
            {
                state.launcher.model_input.clone_from(first);
            }
            state.launcher.discovery_error = None;
            state.launcher.connection = ConnectionOutcome::NotTested;
            state.status_message = format!(
                "Model discovery: {count} model(s) advertised. Left/Right cycles on Model."
            );
            Vec::new()
        }
        AppAction::ModelDiscoveryFailed(reason) => {
            let clean = sanitize_line(&reason, 120);
            state.launcher.discovery_error = Some(clean.clone());
            state.status_message = format!("Model discovery failed: {clean}");
            Vec::new()
        }
        AppAction::ConnectionTested(outcome) => {
            // Discard stale results if the operator cancelled or changed the route mid-flight.
            if state.launcher.connection != ConnectionOutcome::Testing {
                return Vec::new();
            }
            let label = outcome.label();
            state.status_message = format!("Connection test: {label}");
            state.launcher.connection = outcome;
            Vec::new()
        }
        AppAction::ReportSaved(result) => {
            match result {
                Ok(path) => {
                    let display = sanitize_line(&path.display().to_string(), 100);
                    state.push_activity(&format!("Saved report to {display}"));
                    state.status_message = format!("Saved report to {display}");
                }
                Err(err) => {
                    let clean = sanitize_line(&err, 120);
                    state.status_message = format!("Failed to save report: {clean}");
                }
            }
            Vec::new()
        }
    }
}

fn reduce_user_action(state: &mut AppState, action: UserAction) -> Vec<AppEffect> {
    if state.approvals.modal_open {
        return reduce_approval_modal(state, action);
    }

    // Handle Launcher modal actions when open.
    if state.launcher.open {
        return reduce_launcher_action(state, action);
    }

    if state.overview_brief_open {
        return reduce_brief_overlay(state, action);
    }

    if state.search_focused {
        return reduce_search_input(state, action);
    }

    if !matches!(action, UserAction::Quit) {
        state.quit_armed = false;
    }

    match action {
        UserAction::NextView => return enter_view(state, state.active_view.next()),
        UserAction::PrevView => return enter_view(state, state.active_view.prev()),
        UserAction::SelectView(view) => return enter_view(state, view),
        UserAction::MoveDown => move_selection(state, 1),
        UserAction::MoveUp => move_selection(state, -1),
        UserAction::PageDown => move_selection(state, 16),
        UserAction::PageUp => move_selection(state, -16),
        UserAction::FirstItem => move_to_edge(state, false),
        UserAction::LastItem => move_to_edge(state, true),
        UserAction::MoveLeft => return shift_view_or_category(state, false),
        UserAction::MoveRight => return shift_view_or_category(state, true),
        UserAction::Activate if state.active_view == WorkbenchView::Runs => {
            return activate_runs(state);
        }
        UserAction::BackOrClose if state.active_view == WorkbenchView::Runs => go_up_in_runs(state),
        UserAction::ScrollDetailDown if state.active_view == WorkbenchView::Runs => {
            state.runs.scroll_detail(true);
        }
        UserAction::ScrollDetailUp if state.active_view == WorkbenchView::Runs => {
            state.runs.scroll_detail(false);
        }
        UserAction::Activate => handle_activate_in_active_view(state),
        UserAction::BackOrClose => clear_filters_or_leave_evidence(state),
        UserAction::OpenSearch => open_search(state),
        UserAction::CycleSort => cycle_sort(state),
        UserAction::CycleSeverityFilter => cycle_severity_filter(state),
        UserAction::CycleSpecialistFilter => cycle_specialist_filter(state),
        UserAction::ScrollDetailDown => scroll_finding_detail(state, true),
        UserAction::ScrollDetailUp => scroll_finding_detail(state, false),
        UserAction::SelectEvidenceCategory(cat) => {
            state.active_view = WorkbenchView::Evidence;
            state.evidence_category = cat;
            state.evidence_offset = 0;
            state.selected_evidence_row = 0;
        }
        UserAction::OpenLauncher => {
            state.launcher.open = true;
            state.launcher.error_message = None;
        }
        UserAction::SaveCurrentReport => return request_save(state, SaveTarget::Json),
        UserAction::ExportHtmlReport => return request_save(state, SaveTarget::Html),
        UserAction::ExportHandoffMarkdown => {
            return request_save(state, SaveTarget::HandoffMarkdown);
        }
        UserAction::CycleTheme => cycle_theme(state),
        UserAction::ToggleAscii => toggle_glyphs(state),
        UserAction::ToggleHelp => {
            state.help_open = !state.help_open;
        }
        UserAction::ToggleReview => {
            state.review_open = !state.review_open;
        }
        UserAction::ToggleApprovalModal => {
            state.approvals.modal_open = !state.approvals.modal_open;
            state.approvals.last_error = None;
        }
        UserAction::CancelRun => {
            if state.lifecycle.can_cancel() {
                state.lifecycle = state.lifecycle.on(LifecycleEvent::CancelRequested);
                state.push_activity("Cancellation requested by operator...");
                state.status_message =
                    String::from("Cancelling active diagnostic run and terminating child tasks...");
                return vec![AppEffect::CancelActiveRun];
            }
        }
        UserAction::Quit => return request_quit(state),
        UserAction::InputChar(_)
        | UserAction::InputBackspace
        | UserAction::InputClear
        | UserAction::ApproveSelectedRequest
        | UserAction::RejectSelectedRequest
        | UserAction::SteerIntentTogglePause
        | UserAction::SteerIntentCancel
        | UserAction::SteerIntentPrioritise
        | UserAction::SteerIntentDeprioritise => {}
    }

    Vec::new()
}

/// Takes what the evidence store answered for the Runs view.
fn reduce_store_read(state: &mut AppState, action: AppAction) -> Vec<AppEffect> {
    match action {
        AppAction::SitesRead(result) => state
            .runs
            .sites_read(result, nzw_contracts::sites::RUNS_READ),
        AppAction::RunRead(result) => state.runs.run_read(result),
        _ => {}
    }
    Vec::new()
}

/// Opens `view`. The Runs view asks the evidence store for the recorded runs every time it is
/// opened, so it shows what the store holds now, including a run another interface recorded.
fn enter_view(state: &mut AppState, view: WorkbenchView) -> Vec<AppEffect> {
    state.overview_brief_open = false;
    state.active_view = view;
    if view == WorkbenchView::Runs {
        state.runs.start_reading_sites();
        return vec![AppEffect::ReadSites];
    }
    Vec::new()
}

/// Left and right move through evidence categories, or through the views elsewhere.
fn shift_view_or_category(state: &mut AppState, forward: bool) -> Vec<AppEffect> {
    if state.active_view == WorkbenchView::Evidence {
        state.evidence_category = if forward {
            state.evidence_category.next()
        } else {
            state.evidence_category.prev()
        };
        state.evidence_offset = 0;
        state.selected_evidence_row = 0;
        Vec::new()
    } else {
        let next = if forward {
            state.active_view.next()
        } else {
            state.active_view.prev()
        };
        enter_view(state, next)
    }
}

/// `Enter` in the Runs view goes one level down, and reads the run when it reaches the findings.
fn activate_runs(state: &mut AppState) -> Vec<AppEffect> {
    match state.runs.go_down() {
        Some(run) => {
            state.status_message = format!("Reading run {} from the evidence store.", run.as_str());
            vec![AppEffect::ReadRun(run)]
        }
        None => Vec::new(),
    }
}

/// `Esc` in the Runs view goes one level up.
fn go_up_in_runs(state: &mut AppState) {
    if !state.runs.go_up() {
        state.status_message = String::from("Already at the list of sites.");
    }
}

fn open_search(state: &mut AppState) {
    state.active_view = WorkbenchView::Findings;
    state.search_focused = true;
    state.status_message =
        String::from("Search findings by rule ID, title, or description (Enter/Esc done).");
}

fn cycle_sort(state: &mut AppState) {
    state.finding_sort = state.finding_sort.next();
    state.refresh_visible_findings();
    state.status_message = format!("Sorted findings by: {}", state.finding_sort.label());
}

fn cycle_severity_filter(state: &mut AppState) {
    state.finding_filter.cycle_severity();
    state.refresh_visible_findings();
    state.finding_detail_scroll = 0;
    state.status_message = format!(
        "Severity filter: {} ({} visible)",
        state.finding_filter.severity_label(),
        state.visible_finding_indices.len()
    );
}

fn cycle_specialist_filter(state: &mut AppState) {
    state.finding_filter.cycle_dwarf();
    state.refresh_visible_findings();
    state.finding_detail_scroll = 0;
    state.status_message = format!(
        "Specialist filter: {} ({} visible)",
        state.finding_filter.dwarf_label(),
        state.visible_finding_indices.len()
    );
}

/// Scrolls the finding detail pane by three lines; ignored outside the findings view.
fn scroll_finding_detail(state: &mut AppState, down: bool) {
    const STEP: u16 = 3;
    if state.active_view == WorkbenchView::Findings {
        state.finding_detail_scroll = if down {
            state.finding_detail_scroll.saturating_add(STEP)
        } else {
            state.finding_detail_scroll.saturating_sub(STEP)
        };
    }
}

/// Handles input while the Executive Domain Brief overlay is open on the overview.
fn record_approval_effect(
    state: &mut AppState,
    outcome: crate::investigation::escalation::DecisionOutcome,
    label: &str,
    now_unix: i64,
) -> Option<AppEffect> {
    let d = state.approvals.decide_selected(outcome, now_unix).ok()?;
    state.push_activity(&format!(
        "L3 {label} {} recorded by {}",
        d.decision_id, d.actor_principal
    ));
    Some(AppEffect::SendOperatorCommand(
        crate::investigation::OperatorCommand::ApprovalDecision {
            approval_id: d.approval_id,
            principal: d.actor_principal,
            outcome: d.outcome,
            note: d.note,
            decided_at_unix_secs: d.decided_at_unix_secs,
        },
    ))
}

fn steer_intent_effect(
    state: &mut AppState,
    op: crate::tui::state::IntentSteeringOp,
) -> Option<AppEffect> {
    use crate::investigation::OperatorCommand;
    use crate::investigation::acquisition::SteeringAction;
    use crate::tui::state::IntentSteeringOp;
    let idx = state.approvals.selected_intent_index;
    let target = state
        .approvals
        .intents
        .get(idx)
        .map(|r| (r.intent_id.clone(), r.content_version));
    state.approvals.steer_selected_intent(op).ok()?;
    let (intent_id, expected_version) = target?;
    let action = match op {
        IntentSteeringOp::Cancel => SteeringAction::Cancel {
            intent_id,
            expected_version,
        },
        IntentSteeringOp::Pause => SteeringAction::Pause {
            intent_id,
            expected_version,
        },
        IntentSteeringOp::Resume => SteeringAction::Resume {
            intent_id,
            expected_version,
        },
        IntentSteeringOp::RaisePriority | IntentSteeringOp::LowerPriority => {
            let priority = state.approvals.intents.get(idx)?.priority;
            SteeringAction::Reprioritise {
                intent_id,
                expected_version,
                priority,
            }
        }
    };
    Some(AppEffect::SendOperatorCommand(OperatorCommand::Steer(
        action,
    )))
}

fn reduce_approval_modal(state: &mut AppState, action: UserAction) -> Vec<AppEffect> {
    use crate::investigation::escalation::DecisionOutcome;
    use crate::tui::state::IntentSteeringOp;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let effect = match action {
        UserAction::ToggleApprovalModal | UserAction::BackOrClose => {
            state.approvals.modal_open = false;
            state.approvals.last_error = None;
            None
        }
        UserAction::MoveDown => {
            state.approvals.step_approval(1);
            None
        }
        UserAction::MoveUp => {
            state.approvals.step_approval(-1);
            None
        }
        UserAction::MoveRight => {
            state.approvals.step_intent(1);
            None
        }
        UserAction::MoveLeft => {
            state.approvals.step_intent(-1);
            None
        }
        UserAction::ApproveSelectedRequest => {
            record_approval_effect(state, DecisionOutcome::Approved, "approval", now_unix)
        }
        UserAction::RejectSelectedRequest => {
            record_approval_effect(state, DecisionOutcome::Rejected, "rejection", now_unix)
        }
        UserAction::SteerIntentTogglePause => {
            let paused = state
                .approvals
                .intents
                .get(state.approvals.selected_intent_index)
                .is_some_and(|r| r.paused);
            let op = if paused {
                IntentSteeringOp::Resume
            } else {
                IntentSteeringOp::Pause
            };
            steer_intent_effect(state, op)
        }
        UserAction::SteerIntentCancel => steer_intent_effect(state, IntentSteeringOp::Cancel),
        UserAction::SteerIntentPrioritise => {
            steer_intent_effect(state, IntentSteeringOp::RaisePriority)
        }
        UserAction::SteerIntentDeprioritise => {
            steer_intent_effect(state, IntentSteeringOp::LowerPriority)
        }
        _ => None,
    };
    effect.into_iter().collect()
}

fn reduce_brief_overlay(state: &mut AppState, action: UserAction) -> Vec<AppEffect> {
    if !matches!(action, UserAction::Quit) {
        state.quit_armed = false;
    }

    match action {
        UserAction::BackOrClose => {
            state.overview_brief_open = false;
            state.status_message = String::from("Closed Executive Domain Brief.");
        }
        UserAction::Activate => {
            state.overview_brief_open = false;
            if let Some(row) = state.brigade_rows.get(state.selected_brigade_index) {
                let dwarf = row.dwarf_id;
                state.finding_filter.dwarf = Some(dwarf);
                state.refresh_visible_findings();
                state.active_view = WorkbenchView::Findings;
                state.status_message = format!(
                    "Filtered findings to {} ({} finding(s)). Press Esc to clear filter.",
                    dwarf.display_name(),
                    state.visible_finding_indices.len()
                );
            }
        }
        UserAction::InputChar('b') => {
            state.overview_brief_open = false;
            state.active_view = WorkbenchView::Brigade;
            state.status_message = String::from("Switched to Brigade specialist view.");
        }
        UserAction::MoveDown => move_selection(state, 1),
        UserAction::MoveUp => move_selection(state, -1),
        _ => {}
    }
    Vec::new()
}

/// Handles input while the findings search bar has focus.
fn reduce_search_input(state: &mut AppState, action: UserAction) -> Vec<AppEffect> {
    if !matches!(action, UserAction::Quit) {
        state.quit_armed = false;
    }

    match action {
        UserAction::BackOrClose | UserAction::Activate => {
            state.search_focused = false;
            state.status_message = format!(
                "Filter applied ({} / {} findings visible).",
                state.visible_finding_indices.len(),
                state.findings.len()
            );
        }
        UserAction::InputChar(ch) => {
            if state.finding_filter.search_query.len() < 80 {
                state.finding_filter.search_query.push(ch);
                state.refresh_visible_findings();
            }
        }
        UserAction::InputBackspace => {
            state.finding_filter.search_query.pop();
            state.refresh_visible_findings();
        }
        UserAction::InputClear => {
            state.finding_filter.search_query.clear();
            state.refresh_visible_findings();
        }
        _ => {}
    }
    Vec::new()
}

/// Esc: clear active finding filters first, otherwise leave the evidence view.
fn clear_filters_or_leave_evidence(state: &mut AppState) {
    if !state.finding_filter.search_query.is_empty()
        || state.finding_filter.min_severity.is_some()
        || state.finding_filter.dwarf.is_some()
    {
        state.finding_filter.search_query.clear();
        state.finding_filter.min_severity = None;
        state.finding_filter.dwarf = None;
        state.refresh_visible_findings();
        state.status_message = String::from("Cleared all finding filters.");
    } else if state.active_view == WorkbenchView::Evidence {
        state.active_view = WorkbenchView::Findings;
        state.status_message = String::from("Returned to Findings.");
    }
}

/// Requests saving the current report as JSON, or as HTML when `html` is set.
#[derive(Clone, Copy)]
enum SaveTarget {
    Json,
    Html,
    HandoffMarkdown,
}

fn request_save(state: &mut AppState, target: SaveTarget) -> Vec<AppEffect> {
    if matches!(
        state.lifecycle,
        RunLifecycleState::Running
            | RunLifecycleState::Cancelling
            | RunLifecycleState::Cancelled
            | RunLifecycleState::Failed
            | RunLifecycleState::TerminationEscalated
    ) {
        state.status_message =
            String::from("Cannot export report from an active, failed, or cancelled run context.");
        return Vec::new();
    }
    if state.audit_report.is_some() {
        let path = match target {
            SaveTarget::Html => state.output_path.as_ref().map_or_else(
                || PathBuf::from("nzw-report.html"),
                |p| p.with_extension("html"),
            ),
            SaveTarget::HandoffMarkdown => state.output_path.as_ref().map_or_else(
                || PathBuf::from("nzw-handoff.md"),
                |p| p.with_extension("md"),
            ),
            SaveTarget::Json => state
                .output_path
                .clone()
                .unwrap_or_else(|| PathBuf::from("nzw-report.json")),
        };
        return vec![AppEffect::SaveReport(path)];
    }
    state.status_message = match target {
        SaveTarget::Html => {
            String::from("No AuditReport available to export yet. Run an inspection first.")
        }
        SaveTarget::HandoffMarkdown => String::from(
            "No AuditReport available for handoff export yet. Run an inspection first.",
        ),
        SaveTarget::Json => {
            String::from("No AuditReport available to save yet. Run an inspection first.")
        }
    };
    Vec::new()
}

fn cycle_theme(state: &mut AppState) {
    let next_mode = match state.theme.mode {
        ThemeMode::StandardDark => ThemeMode::HighContrast,
        ThemeMode::HighContrast => ThemeMode::Monochrome,
        ThemeMode::Monochrome => ThemeMode::StandardDark,
    };
    state.theme = Theme::new(next_mode, state.theme.glyphs);
    state.status_message = format!("Theme mode: {:?}", state.theme.mode);
}

fn toggle_glyphs(state: &mut AppState) {
    let next_glyphs = match state.theme.glyphs {
        GlyphSet::Unicode => GlyphSet::Ascii,
        GlyphSet::Ascii => GlyphSet::Unicode,
    };
    state.theme = Theme::new(state.theme.mode, next_glyphs);
    state.status_message = format!("Glyph mode: {:?}", state.theme.glyphs);
}

/// `q`: arm the quit while a run is active, otherwise stop (cancelling the run if needed).
fn request_quit(state: &mut AppState) -> Vec<AppEffect> {
    if state.lifecycle.can_cancel() && !state.quit_armed {
        state.quit_armed = true;
        state.status_message = String::from(
            "Run still in progress — press q again to cancel and quit, or Esc to cancel run only.",
        );
        return Vec::new();
    }
    state.should_quit = true;
    if matches!(
        state.lifecycle,
        RunLifecycleState::Running | RunLifecycleState::Cancelling
    ) {
        return vec![AppEffect::CancelActiveRun, AppEffect::Quit];
    }
    vec![AppEffect::Quit]
}

fn reduce_launcher_action(state: &mut AppState, action: UserAction) -> Vec<AppEffect> {
    if !matches!(action, UserAction::Quit) {
        state.quit_armed = false;
    }

    match action {
        UserAction::BackOrClose => {
            if state.launcher.connection == ConnectionOutcome::Testing {
                state.launcher.connection = ConnectionOutcome::Cancelled;
                "Connection test: cancelled".clone_into(&mut state.status_message);
                return vec![AppEffect::CancelConnectionTest];
            }
            // Only close Launcher if we already have a run or report loaded; otherwise stay in Launcher.
            if state.audit_report.is_some()
                || state.snapshot.is_some()
                || !state.history_rows.is_empty()
                || matches!(
                    state.lifecycle,
                    RunLifecycleState::Running
                        | RunLifecycleState::Completed
                        | RunLifecycleState::Partial
                )
            {
                state.launcher.open = false;
            }
        }
        UserAction::MoveDown | UserAction::NextView => {
            state.launcher.focused_field = state.launcher.focused_field.next();
        }
        UserAction::MoveUp | UserAction::PrevView => {
            state.launcher.focused_field = state.launcher.focused_field.prev();
        }
        UserAction::MoveLeft => launcher_adjust(state, false),
        UserAction::MoveRight => launcher_adjust(state, true),
        UserAction::InputChar(ch) => launcher_type_char(state, ch),
        UserAction::InputBackspace => launcher_backspace(state),
        UserAction::InputClear => launcher_clear(state),
        UserAction::Activate => return launcher_activate(state),
        UserAction::ToggleHelp => {
            state.help_open = !state.help_open;
        }
        UserAction::ToggleReview => {
            state.review_open = !state.review_open;
        }
        UserAction::ToggleApprovalModal => {
            state.approvals.modal_open = !state.approvals.modal_open;
            state.approvals.last_error = None;
        }
        UserAction::Quit => {
            state.should_quit = true;
            return vec![AppEffect::Quit];
        }
        _ => {}
    }
    Vec::new()
}

/// Left and right adjust the focused launcher field: cycle a choice or flip a toggle.
fn launcher_adjust(state: &mut AppState, forward: bool) {
    match state.launcher.focused_field {
        LauncherField::Mode => {
            state.launcher.mode = if forward {
                cycle_mode_next(state.launcher.mode)
            } else {
                cycle_mode_prev(state.launcher.mode)
            };
        }
        LauncherField::Provider => {
            state.launcher.provider = cycle_provider(state.launcher.provider, forward);
            reset_route_verification(state);
        }
        LauncherField::Model if !state.launcher.discovered_models.is_empty() => {
            cycle_discovered_model(state, forward);
        }
        _ => toggle_launcher_bool(state),
    }
}

/// Appends a character to the focused text field, within its length bound.
fn launcher_type_char(state: &mut AppState, ch: char) {
    match state.launcher.focused_field {
        LauncherField::TargetUrl if state.launcher.target_input.len() < 256 => {
            state.launcher.target_input.push(ch);
            state.launcher.error_message = None;
        }
        LauncherField::Model if state.launcher.model_input.len() < 200 => {
            state.launcher.model_input.push(ch);
            state.launcher.error_message = None;
            state.launcher.connection = ConnectionOutcome::NotTested;
        }
        LauncherField::Credential if state.launcher.credential_input.char_count() < 4096 => {
            state.launcher.credential_input.push(ch);
            state.launcher.error_message = None;
            state.launcher.connection = ConnectionOutcome::NotTested;
        }
        _ => {}
    }
}

/// Removes the last character of the focused text field.
fn launcher_backspace(state: &mut AppState) {
    match state.launcher.focused_field {
        LauncherField::TargetUrl => {
            state.launcher.target_input.pop();
            state.launcher.error_message = None;
        }
        LauncherField::Model => {
            state.launcher.model_input.pop();
            state.launcher.connection = ConnectionOutcome::NotTested;
        }
        LauncherField::Credential => {
            state.launcher.credential_input.pop();
            state.launcher.connection = ConnectionOutcome::NotTested;
        }
        _ => {}
    }
}

/// Clears the focused text field.
fn launcher_clear(state: &mut AppState) {
    match state.launcher.focused_field {
        LauncherField::TargetUrl => {
            state.launcher.target_input.clear();
            state.launcher.error_message = None;
        }
        LauncherField::Model => {
            state.launcher.model_input.clear();
            state.launcher.connection = ConnectionOutcome::NotTested;
        }
        LauncherField::Credential => {
            state.launcher.credential_input.clear();
            state.launcher.connection = ConnectionOutcome::NotTested;
        }
        _ => {}
    }
}

/// Enter on a launcher field: cycle a choice, flip a toggle, run a probe or launch.
fn launcher_activate(state: &mut AppState) -> Vec<AppEffect> {
    match state.launcher.focused_field {
        LauncherField::Mode => {
            state.launcher.mode = cycle_mode_next(state.launcher.mode);
        }
        LauncherField::Provider => {
            state.launcher.provider = cycle_provider(state.launcher.provider, true);
            reset_route_verification(state);
        }
        LauncherField::BrowserToggle
        | LauncherField::AxeToggle
        | LauncherField::LighthouseToggle => {
            toggle_launcher_bool(state);
        }
        LauncherField::TestConnection => {
            return request_connection_probe(state, false);
        }
        LauncherField::TestInvocation => {
            return request_connection_probe(state, true);
        }
        LauncherField::DiscoverModels => {
            return request_model_discovery(state);
        }
        LauncherField::TargetUrl
        | LauncherField::Model
        | LauncherField::Credential
        | LauncherField::StartButton => {
            return try_launch_from_launcher(state);
        }
    }
    Vec::new()
}

const fn cycle_provider(provider: ProviderKind, forward: bool) -> ProviderKind {
    match (provider, forward) {
        (ProviderKind::OpenAi, true) | (ProviderKind::Ollama, false) => ProviderKind::Anthropic,
        (ProviderKind::Anthropic, true) | (ProviderKind::OpenAi, false) => ProviderKind::Ollama,
        (ProviderKind::Ollama, true) | (ProviderKind::Anthropic, false) => ProviderKind::OpenAi,
    }
}

/// Resolves the model specification the operator configured in the Launcher.
/// Discards verification results that no longer describe the selected route.
fn reset_route_verification(state: &mut AppState) {
    state.launcher.connection = ConnectionOutcome::NotTested;
    state.launcher.discovered_models.clear();
    state.launcher.discovery_error = None;
}

fn launcher_model_spec(state: &AppState) -> Result<ModelSpec, String> {
    let model = state.launcher.model_input.trim();
    let configured = state
        .config
        .as_ref()
        .map(|config| config.models.resolve_for_dwarf(DwarfId::Kommandant).clone());
    if !model.is_empty() {
        // The operator changed the model, not the endpoint: keep the configured endpoint
        // and credential variable when the provider still matches.
        return Ok(match configured {
            Some(configured) => configured.with_model_override(state.launcher.provider, model),
            None => ModelSpec {
                provider: state.launcher.provider,
                model: model.to_owned(),
                base_url: None,
                api_key_env: None,
            },
        });
    }
    match configured {
        Some(configured) => Ok(configured),
        None => Err(String::from(
            "Enter a model identifier or provide a configuration file; no model is configured for KommandantZwerg.",
        )),
    }
}

/// Moves a pending credential into the session store, returning its scope.
fn absorb_launcher_credential(state: &mut AppState, spec: &ModelSpec) {
    if let Some(secret) = state.launcher.credential_input.take() {
        state
            .credentials
            .insert(CredentialScope::for_model_spec(spec), secret);
    }
}

fn request_connection_probe(state: &mut AppState, billable: bool) -> Vec<AppEffect> {
    let spec = match launcher_model_spec(state) {
        Ok(spec) => spec,
        Err(message) => {
            state.launcher.error_message = Some(sanitize_line(&message, 120));
            return Vec::new();
        }
    };
    absorb_launcher_credential(state, &spec);
    let resolved = state.credentials.resolve(&spec);
    state.launcher.connection = ConnectionOutcome::Testing;
    let credential = resolved.map(|resolved| resolved.secret);
    if billable {
        state.status_message = format!(
            "Testing billable invocation (max 16 tokens) for {} ...",
            spec.model
        );
        vec![AppEffect::TestInvocation { spec, credential }]
    } else {
        state.status_message = format!(
            "Checking reachability (non-billable) for {} ...",
            spec.model
        );
        vec![AppEffect::TestConnection { spec, credential }]
    }
}

/// Requests bounded model discovery from the configured provider.
fn request_model_discovery(state: &mut AppState) -> Vec<AppEffect> {
    let spec = match launcher_model_spec(state) {
        Ok(mut spec) => {
            // Discovery only needs the provider and endpoint, not a model name.
            spec.model.clear();
            spec
        }
        Err(message) => {
            state.launcher.error_message = Some(sanitize_line(&message, 120));
            return Vec::new();
        }
    };
    absorb_launcher_credential(state, &spec);
    let resolved = state.credentials.resolve(&spec);
    state.launcher.discovery_error = None;
    state.status_message = format!("Discovering {} models ...", spec.provider.as_str());
    vec![AppEffect::DiscoverModels {
        spec,
        credential: resolved.map(|resolved| resolved.secret),
    }]
}

fn cycle_discovered_model(state: &mut AppState, forward: bool) {
    let models = &state.launcher.discovered_models;
    if models.is_empty() {
        return;
    }
    let current = models
        .iter()
        .position(|model| model == &state.launcher.model_input);
    let next = match (current, forward) {
        (Some(index), true) => (index + 1) % models.len(),
        (Some(0) | None, false) => models.len() - 1,
        (Some(index), false) => index - 1,
        (None, true) => 0,
    };
    let model = models[next].clone();
    state.launcher.model_input = model;
    state.launcher.connection = ConnectionOutcome::NotTested;
}

const fn cycle_mode_next(mode: DiagnosticRunMode) -> DiagnosticRunMode {
    match mode {
        DiagnosticRunMode::DeterministicCheck => DiagnosticRunMode::ReconnaissanceCrawl,
        DiagnosticRunMode::ReconnaissanceCrawl => DiagnosticRunMode::AgenticInvestigation,
        DiagnosticRunMode::AgenticInvestigation => DiagnosticRunMode::AutonomousPatrol,
        DiagnosticRunMode::AutonomousPatrol | DiagnosticRunMode::OfflineExploration => {
            DiagnosticRunMode::DeterministicCheck
        }
    }
}

const fn cycle_mode_prev(mode: DiagnosticRunMode) -> DiagnosticRunMode {
    match mode {
        DiagnosticRunMode::DeterministicCheck | DiagnosticRunMode::OfflineExploration => {
            DiagnosticRunMode::AutonomousPatrol
        }
        DiagnosticRunMode::ReconnaissanceCrawl => DiagnosticRunMode::DeterministicCheck,
        DiagnosticRunMode::AgenticInvestigation => DiagnosticRunMode::ReconnaissanceCrawl,
        DiagnosticRunMode::AutonomousPatrol => DiagnosticRunMode::AgenticInvestigation,
    }
}

fn toggle_launcher_bool(state: &mut AppState) {
    match state.launcher.focused_field {
        LauncherField::BrowserToggle => {
            state.launcher.enable_browser = !state.launcher.enable_browser;
        }
        LauncherField::AxeToggle => {
            state.launcher.enable_axe = !state.launcher.enable_axe;
        }
        LauncherField::LighthouseToggle => {
            state.launcher.enable_lighthouse = !state.launcher.enable_lighthouse;
        }
        _ => {}
    }
}

fn try_launch_from_launcher(state: &mut AppState) -> Vec<AppEffect> {
    let raw = state.launcher.target_input.trim();
    match AuditTarget::parse(raw, state.launcher.policy) {
        Ok(target) => {
            // Validate model configuration before mutating or clearing the previous run's state.
            let model = state.launcher.model_input.trim().to_owned();
            let model_spec = match launcher_model_spec(state) {
                Ok(spec) => Some(spec),
                Err(message) => {
                    if matches!(
                        state.launcher.mode,
                        crate::events::DiagnosticRunMode::AgenticInvestigation
                    ) {
                        state.launcher.open = true;
                        state.launcher.error_message = Some(sanitize_line(&message, 120));
                        return Vec::new();
                    }
                    None
                }
            };
            state.launcher.open = false;
            state.launcher.error_message = None;
            state.target_url = sanitize_url_for_display(target.as_str(), 120);
            state.run_mode = state.launcher.mode;
            state.lifecycle = state.lifecycle.on(LifecycleEvent::Started);
            state.active_view = WorkbenchView::Overview;
            state.reset_for_new_run();
            if let Some(spec) = model_spec {
                absorb_launcher_credential(state, &spec);
            }
            state.status_message = format!(
                "Starting {} against {}...",
                state.run_mode.label(),
                state.target_url
            );
            vec![AppEffect::StartRun(RunLaunchSpec {
                target,
                mode: state.launcher.mode,
                enable_browser: state.launcher.enable_browser,
                enable_axe: state.launcher.enable_axe,
                enable_lighthouse: state.launcher.enable_lighthouse,
                provider: state.launcher.provider,
                model,
                evidence_dir: state.evidence_dir.clone(),
                max_pages: state.crawl_max_pages,
                max_depth: state.crawl_max_depth,
            })]
        }
        Err(err) => {
            state.launcher.error_message = Some(sanitize_line(&err.to_string(), 100));
            Vec::new()
        }
    }
}

fn move_selection(state: &mut AppState, delta: isize) {
    match state.active_view {
        WorkbenchView::System => {}
        WorkbenchView::Runs => state.runs.move_by(delta),
        WorkbenchView::Overview | WorkbenchView::Brigade => {
            state.selected_brigade_index = step_index(
                state.selected_brigade_index,
                state.brigade_rows.len(),
                delta,
            );
        }
        WorkbenchView::Targets => {
            state.selected_target_index =
                step_index(state.selected_target_index, state.target_rows.len(), delta);
        }
        WorkbenchView::Findings => {
            let prev = state.selected_finding_pos;
            state.selected_finding_pos = step_index(
                state.selected_finding_pos,
                state.visible_finding_indices.len(),
                delta,
            );
            if state.selected_finding_pos != prev {
                state.finding_detail_scroll = 0;
            }
        }
        WorkbenchView::Evidence => {
            if delta.abs() >= 16 {
                if delta > 0 {
                    state.evidence_offset = state.evidence_offset.saturating_add(PAGE_SIZE);
                } else {
                    state.evidence_offset = state.evidence_offset.saturating_sub(PAGE_SIZE);
                }
                state.selected_evidence_row = 0;
            } else {
                state.selected_evidence_row =
                    step_index(state.selected_evidence_row, PAGE_SIZE, delta);
            }
        }
        WorkbenchView::Investigation => {
            state.selected_hypothesis_index = step_index(
                state.selected_hypothesis_index,
                state.hypotheses.len(),
                delta,
            );
        }
        WorkbenchView::Topology => {
            state.selected_topology_index = step_index(
                state.selected_topology_index,
                state.topology_rows.len(),
                delta,
            );
        }
        WorkbenchView::History => {
            state.selected_history_index = step_index(
                state.selected_history_index,
                state.history_rows.len(),
                delta,
            );
        }
    }
}

fn move_to_edge(state: &mut AppState, last: bool) {
    match state.active_view {
        WorkbenchView::System => {}
        WorkbenchView::Runs => state.runs.move_to_edge(last),
        WorkbenchView::Overview | WorkbenchView::Brigade => {
            state.selected_brigade_index = if last {
                state.brigade_rows.len().saturating_sub(1)
            } else {
                0
            };
        }
        WorkbenchView::Targets => {
            state.selected_target_index = if last {
                state.target_rows.len().saturating_sub(1)
            } else {
                0
            };
        }
        WorkbenchView::Findings => {
            let prev = state.selected_finding_pos;
            state.selected_finding_pos = if last {
                state.visible_finding_indices.len().saturating_sub(1)
            } else {
                0
            };
            if state.selected_finding_pos != prev {
                state.finding_detail_scroll = 0;
            }
        }
        WorkbenchView::Evidence => {
            if !last {
                state.evidence_offset = 0;
                state.selected_evidence_row = 0;
            }
        }
        WorkbenchView::Investigation => {
            state.selected_hypothesis_index = if last {
                state.hypotheses.len().saturating_sub(1)
            } else {
                0
            };
        }
        WorkbenchView::Topology => {
            state.selected_topology_index = if last {
                state.topology_rows.len().saturating_sub(1)
            } else {
                0
            };
        }
        WorkbenchView::History => {
            state.selected_history_index = if last {
                state.history_rows.len().saturating_sub(1)
            } else {
                0
            };
        }
    }
}

fn handle_activate_in_active_view(state: &mut AppState) {
    match state.active_view {
        WorkbenchView::Findings => {
            if let Some(finding) = state.selected_finding() {
                let category = finding.primary_evidence_category;
                let rule = finding.rule_id.clone();
                state.evidence_category = category;
                state.evidence_offset = 0;
                state.selected_evidence_row = 0;
                state.active_view = WorkbenchView::Evidence;
                state.status_message = format!(
                    "Inspecting {} evidence supporting finding '{}'.",
                    category.label(),
                    rule
                );
            }
        }
        WorkbenchView::Overview => {
            if !state.brigade_rows.is_empty() {
                state.overview_brief_open = true;
                if let Some(row) = state.brigade_rows.get(state.selected_brigade_index) {
                    state.status_message = format!(
                        "Executive Domain Brief: {} ({}) — Enter for Findings, b for Brigade, Esc to close.",
                        row.display_name,
                        row.dwarf_id.english_domain()
                    );
                }
            }
        }
        WorkbenchView::Brigade => {
            if let Some(row) = state.brigade_rows.get(state.selected_brigade_index) {
                let dwarf = row.dwarf_id;
                state.finding_filter.dwarf = Some(dwarf);
                state.refresh_visible_findings();
                state.active_view = WorkbenchView::Findings;
                state.status_message = format!(
                    "Filtered findings to {} ({} finding(s)). Press Esc to clear filter.",
                    dwarf.display_name(),
                    state.visible_finding_indices.len()
                );
            }
        }
        WorkbenchView::Targets => {
            state.active_view = WorkbenchView::Findings;
        }
        WorkbenchView::History => {
            state.compare_selected_history_entry();
        }
        _ => {}
    }
}

fn step_index(current: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        return 0;
    }
    let cur = isize::try_from(current).unwrap_or(0);
    let max_idx = isize::try_from(len.saturating_sub(1)).unwrap_or(0);
    let next = (cur + delta).clamp(0, max_idx);
    usize::try_from(next).unwrap_or(0)
}

fn reduce_diagnostic_event(state: &mut AppState, event: DiagnosticEvent) {
    let is_run_started = matches!(event.payload, DiagnosticEventPayload::RunStarted { .. });
    let is_in_flight = matches!(
        state.lifecycle,
        RunLifecycleState::Running
            | RunLifecycleState::Cancelling
            | RunLifecycleState::TerminationEscalated
    );
    if let Some(active) = state.active_run_id.as_deref() {
        if active != event.run_id.as_str() {
            if is_run_started && !is_in_flight {
                state.reset_for_new_run();
                state.active_run_id = Some(event.run_id.0.clone());
            } else {
                // Stale events from an earlier or cancelled run must never mutate the active run.
                return;
            }
        }
    } else {
        state.active_run_id = Some(event.run_id.0.clone());
    }

    state.system_metrics.total_events_received += 1;
    state.system_metrics.dropped_progress_events = event.dropped_progress_events;
    state.system_metrics.dropped_events = event.dropped_events;
    let expected_sequence = state.system_metrics.last_event_sequence.saturating_add(1);
    if event.sequence > expected_sequence {
        state.system_metrics.sequence_gap_events += event.sequence - expected_sequence;
    }
    state.system_metrics.last_event_sequence = event.sequence;

    match event.payload {
        payload @ (DiagnosticEventPayload::RunStarted { .. }
        | DiagnosticEventPayload::RunCompleted { .. }
        | DiagnosticEventPayload::RunPartiallyCompleted { .. }
        | DiagnosticEventPayload::RunFailed { .. }
        | DiagnosticEventPayload::RunCancelled { .. }) => reduce_run_event(state, payload),
        payload @ (DiagnosticEventPayload::TargetDiscovered { .. }
        | DiagnosticEventPayload::CollectionStarted { .. }
        | DiagnosticEventPayload::CollectionProgress { .. }
        | DiagnosticEventPayload::CollectionCompleted { .. }
        | DiagnosticEventPayload::CollectionFailed { .. }
        | DiagnosticEventPayload::CollectionUnavailable { .. }
        | DiagnosticEventPayload::CollectionSkipped { .. }) => {
            reduce_collection_event(state, payload);
        }
        payload @ (DiagnosticEventPayload::AnalysisStarted { .. }
        | DiagnosticEventPayload::AnalysisCompleted { .. }
        | DiagnosticEventPayload::FindingRecorded { .. }) => reduce_analysis_event(state, payload),
        payload @ (DiagnosticEventPayload::SpecialistActivated { .. }
        | DiagnosticEventPayload::HypothesisProposed { .. }
        | DiagnosticEventPayload::HypothesisEvaluated { .. }) => {
            reduce_agent_event(state, payload);
        }
        payload @ (DiagnosticEventPayload::ToolRequested { .. }
        | DiagnosticEventPayload::ToolAuthorised { .. }
        | DiagnosticEventPayload::ToolRejected { .. }
        | DiagnosticEventPayload::ToolCompleted { .. }) => reduce_tool_event(state, payload),
        DiagnosticEventPayload::BudgetUpdated {
            llm_turns_used,
            max_llm_turns,
            tool_calls_used,
            max_tool_calls,
            elapsed_ms,
        } => {
            state.system_metrics.llm_turns_used = llm_turns_used;
            state.system_metrics.max_llm_turns = max_llm_turns;
            state.system_metrics.tool_calls_used = tool_calls_used;
            state.system_metrics.max_tool_calls = max_tool_calls;
            state.system_metrics.elapsed_ms = elapsed_ms;
        }
        DiagnosticEventPayload::Warning { message } => {
            state.push_activity(&format!("WARN: {message}"));
        }
    }
}

/// Run lifecycle events.
fn reduce_run_event(state: &mut AppState, payload: DiagnosticEventPayload) {
    match payload {
        DiagnosticEventPayload::RunStarted { mode, target } => {
            let run_id = state.active_run_id.clone();
            state.reset_for_new_run();
            state.active_run_id = run_id;
            state.run_mode = mode;
            state.target_url = sanitize_url_for_display(&target, 120);
            state.lifecycle = state.lifecycle.on(LifecycleEvent::Started);
            state.push_activity(&format!("Run started ({}) for {}", mode.label(), target));
        }
        DiagnosticEventPayload::RunCompleted { summary } => {
            state.push_activity(&format!("Run completed: {summary}"));
        }
        DiagnosticEventPayload::RunPartiallyCompleted { reason } => {
            state.lifecycle = state.lifecycle.on(LifecycleEvent::PartiallyCompleted);
            state.push_activity(&format!("Run partially completed: {reason}"));
        }
        DiagnosticEventPayload::RunFailed { error } => {
            state.lifecycle = state.lifecycle.on(LifecycleEvent::Failed);
            state.push_activity(&format!("Run failed: {error}"));
        }
        DiagnosticEventPayload::RunCancelled { reason } => {
            state.lifecycle = state.lifecycle.on(LifecycleEvent::Cancelled);
            state.push_activity(&format!("Run cancelled: {reason}"));
        }
        _ => {}
    }
}

/// Target discovery and collector progress events.
fn reduce_collection_event(state: &mut AppState, payload: DiagnosticEventPayload) {
    match payload {
        DiagnosticEventPayload::TargetDiscovered {
            url,
            depth,
            source,
            status,
        } => {
            let display_url = sanitize_url_for_display(&url, 100);
            let insp_state = match status.as_str() {
                "investigated" | "completed" => TargetInspectionState::Completed,
                "partial" => TargetInspectionState::Partial,
                "failed" | "unreachable" => TargetInspectionState::Failed,
                "budget" | "skipped" => TargetInspectionState::SkippedBudget,
                _ => TargetInspectionState::Queued,
            };
            if let Some(existing) = state
                .target_rows
                .iter_mut()
                .find(|r| r.display_url == display_url)
            {
                existing.state = insp_state;
            } else {
                state.target_rows.push(TargetSurfaceRow {
                    display_url: display_url.clone(),
                    discovery_source: sanitize_line(&source, 24),
                    depth,
                    page_type: String::from("Discovered"),
                    http_status: None,
                    state: insp_state,
                    evidence_summary: String::from("Pending"),
                    findings_count: None,
                });
            }
            state.push_activity(&format!("Target {display_url} ({status})"));
        }
        DiagnosticEventPayload::CollectionStarted { collector } => {
            set_collector_status(
                state,
                collector,
                OperationalStatus::Running,
                "Collecting...",
            );
            state.push_activity(&format!("Collector {} started", collector.label()));
        }
        DiagnosticEventPayload::CollectionProgress {
            collector,
            completed_units,
            total_units,
            detail,
        } => {
            let progress_str = total_units.map_or_else(
                || format!("{completed_units} ({detail})"),
                |tot| format!("{completed_units}/{tot} ({detail})"),
            );
            set_collector_status(state, collector, OperationalStatus::Running, &progress_str);
        }
        DiagnosticEventPayload::CollectionCompleted {
            collector,
            partial,
            warnings,
        } => {
            let status = if partial {
                OperationalStatus::Partial
            } else {
                OperationalStatus::Done
            };
            let summary = if partial {
                format!("Partial ({} warning(s))", warnings.len())
            } else {
                String::from("Captured")
            };
            set_collector_status(state, collector, status, &summary);
            state.push_activity(&format!(
                "Collector {} completed ({summary})",
                collector.label()
            ));
        }
        DiagnosticEventPayload::CollectionFailed { collector, error } => {
            set_collector_status(state, collector, OperationalStatus::Failed, &error);
            state.push_activity(&format!("Collector {} failed: {error}", collector.label()));
        }
        DiagnosticEventPayload::CollectionUnavailable { collector, reason } => {
            set_collector_status(state, collector, OperationalStatus::Unavailable, &reason);
        }
        DiagnosticEventPayload::CollectionSkipped { collector, reason } => {
            set_collector_status(state, collector, OperationalStatus::Skipped, &reason);
        }
        _ => {}
    }
}

/// Analyser progress and finding events.
fn reduce_analysis_event(state: &mut AppState, payload: DiagnosticEventPayload) {
    match payload {
        DiagnosticEventPayload::AnalysisStarted { dwarf } => {
            if let Some(row) = state.brigade_rows.iter_mut().find(|r| r.dwarf_id == dwarf) {
                row.status = OperationalStatus::Running;
                row.is_agent_activity = false;
                row.current_activity = String::from("Evaluating deterministic rules...");
            }
        }
        DiagnosticEventPayload::AnalysisCompleted {
            dwarf,
            checks_total,
            checks_passed,
            checks_failed,
            checks_skipped,
            checks_inconclusive,
        } => {
            if let Some(row) = state.brigade_rows.iter_mut().find(|r| r.dwarf_id == dwarf) {
                row.checks_total = checks_total;
                row.checks_passed = checks_passed;
                row.checks_failed = checks_failed;
                row.checks_skipped = checks_skipped;
                row.checks_inconclusive = checks_inconclusive;
                row.status = crate::tui::state::brigade_status_for_counts(
                    checks_total,
                    checks_passed,
                    checks_failed,
                    checks_skipped,
                    checks_inconclusive,
                );
                row.current_activity =
                    format!("Completed {checks_total} checks ({checks_failed} failed)");
            }
            state.push_activity(&format!(
                "{} evaluated {} checks ({} failed)",
                dwarf.display_name(),
                checks_total,
                checks_failed
            ));
        }
        DiagnosticEventPayload::FindingRecorded {
            dwarf,
            rule_id,
            title,
            severity,
            ..
        } => {
            if let Some(row) = state.brigade_rows.iter_mut().find(|r| r.dwarf_id == dwarf) {
                row.findings_count += 1;
            }
            state.push_activity(&format!(
                "[{:?}] {}: {} ({})",
                severity,
                dwarf.display_name(),
                title,
                rule_id
            ));
        }
        _ => {}
    }
}

/// Specialist and hypothesis events from the agentic investigation.
fn reduce_agent_event(state: &mut AppState, payload: DiagnosticEventPayload) {
    match payload {
        DiagnosticEventPayload::SpecialistActivated { dwarf, focus } => {
            if let Some(row) = state.brigade_rows.iter_mut().find(|r| r.dwarf_id == dwarf) {
                row.status = OperationalStatus::Running;
                row.is_agent_activity = true;
                row.current_activity = sanitize_line(&format!("Agent consultation: {focus}"), 100);
            }
            state.push_activity(&format!(
                "Specialist {} activated: {}",
                dwarf.display_name(),
                focus
            ));
        }
        DiagnosticEventPayload::HypothesisProposed {
            hypothesis_id,
            originating_rule,
            proposed_explanation,
            requested_tool,
        } => {
            if let Some(row) = state
                .brigade_rows
                .iter_mut()
                .find(|r| r.dwarf_id == DwarfId::Kommandant)
            {
                row.status = OperationalStatus::Running;
                row.is_agent_activity = true;
                row.current_activity =
                    sanitize_line(&format!("Testing {hypothesis_id} via {requested_tool}"), 96);
            }
            state.hypotheses.push(HypothesisRow {
                id: sanitize_line(&hypothesis_id, 32),
                originating_rule: sanitize_line(&originating_rule, 96),
                originating_rule_verified: true,
                proposed_explanation: sanitize_line(&proposed_explanation, 220),
                requested_tool: sanitize_line(&requested_tool, 64),
                status: HypothesisStatus::Proposed,
                evaluation_summary: None,
                supporting_evidence: Vec::new(),
                contradictory_evidence: Vec::new(),
                missing_evidence: Vec::new(),
            });
            state.push_activity(&format!(
                "Hypothesis {hypothesis_id} proposed (origin: {originating_rule})"
            ));
        }
        DiagnosticEventPayload::HypothesisEvaluated {
            hypothesis_id,
            status,
            summary,
        } => {
            if let Some(h) = state.hypotheses.iter_mut().find(|h| h.id == hypothesis_id) {
                h.status = match status.to_ascii_lowercase().as_str() {
                    "supported" => HypothesisStatus::Supported,
                    "rejected" => HypothesisStatus::Rejected,
                    _ => HypothesisStatus::Inconclusive,
                };
                if let Some(s) = summary {
                    h.evaluation_summary = Some(sanitize_line(&s, 220));
                }
            }
            state.push_activity(&format!("Hypothesis {hypothesis_id} evaluated: {status}"));
        }
        _ => {}
    }
}

/// Tool request, authorisation and completion events from the agentic investigation.
fn reduce_tool_event(state: &mut AppState, payload: DiagnosticEventPayload) {
    match payload {
        DiagnosticEventPayload::ToolRequested { tool_id } => {
            state.tool_trace.push(ToolActivityRow {
                tool_id: sanitize_line(&tool_id, 64),
                status: OperationalStatus::Queued,
                summary: String::from("Requested by KommandantZwerg"),
            });
            state.push_activity(&format!("Tool requested: {tool_id}"));
        }
        DiagnosticEventPayload::ToolAuthorised { tool_id } => {
            if let Some(t) = state
                .tool_trace
                .iter_mut()
                .rev()
                .find(|t| t.tool_id == tool_id)
            {
                t.status = OperationalStatus::Running;
                t.summary = String::from("Authorised and executing");
            }
        }
        DiagnosticEventPayload::ToolRejected { tool_id, reason } => {
            if let Some(t) = state
                .tool_trace
                .iter_mut()
                .rev()
                .find(|t| t.tool_id == tool_id)
            {
                t.status = OperationalStatus::Blocked;
                t.summary = sanitize_line(&reason, 100);
            }
            state.push_activity(&format!("Tool {tool_id} rejected: {reason}"));
        }
        DiagnosticEventPayload::ToolCompleted {
            tool_id,
            succeeded,
            summary,
        } => {
            if let Some(t) = state
                .tool_trace
                .iter_mut()
                .rev()
                .find(|t| t.tool_id == tool_id)
            {
                t.status = if succeeded {
                    OperationalStatus::Done
                } else {
                    OperationalStatus::Failed
                };
                t.summary = sanitize_line(&summary, 100);
            }
            state.push_activity(&format!(
                "Tool {tool_id} {}",
                if succeeded { "completed" } else { "failed" }
            ));
        }
        _ => {}
    }
}

fn set_collector_status(
    state: &mut AppState,
    collector: CollectorId,
    status: OperationalStatus,
    summary: &str,
) {
    let clean = sanitize_line(summary, 72);
    if let Some(entry) = state
        .system_metrics
        .collector_statuses
        .iter_mut()
        .find(|(c, _, _)| *c == collector)
    {
        entry.1 = status;
        entry.2 = clean;
    } else {
        state
            .system_metrics
            .collector_statuses
            .push((collector, status, clean));
    }
}

#[cfg(test)]
mod tests;
