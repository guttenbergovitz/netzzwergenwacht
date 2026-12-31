use super::*;
use crate::events::{DiagnosticEvent, DiagnosticEventPayload, EventContext, RunId};
use crate::tui::state::operational_status;

fn event(sequence: u64, dropped_events: u64) -> DiagnosticEvent {
    DiagnosticEvent {
        run_id: RunId::new("run-gap"),
        sequence,
        elapsed_ms: 5,
        dropped_progress_events: 0,
        dropped_events,
        context: EventContext::new(),
        payload: DiagnosticEventPayload::Warning {
            message: format!("event {sequence}"),
        },
    }
}

#[test]
fn event_sequence_gaps_are_visible_in_system_metrics() {
    let mut state = AppState::default();
    reduce_diagnostic_event(&mut state, event(1, 0));
    reduce_diagnostic_event(&mut state, event(4, 2));

    assert_eq!(state.system_metrics.total_events_received, 2);
    assert_eq!(state.system_metrics.last_event_sequence, 4);
    assert_eq!(state.system_metrics.sequence_gap_events, 2);
    assert_eq!(state.system_metrics.dropped_events, 2);
}

#[test]
fn cancellation_is_only_reported_after_the_task_settles() {
    let mut state = AppState {
        lifecycle: RunLifecycleState::Running,
        ..AppState::default()
    };
    state.launcher.open = false;

    let effects = reduce(&mut state, AppAction::User(UserAction::CancelRun));
    assert_eq!(state.lifecycle, RunLifecycleState::Cancelling);
    assert_eq!(effects, vec![AppEffect::CancelActiveRun]);

    let effects = reduce(
        &mut state,
        AppAction::CancellationSettled { escalated: false },
    );
    assert_eq!(state.lifecycle, RunLifecycleState::Cancelled);
    assert_eq!(effects.len(), 0, "settlement must not request new effects");
    assert_eq!(
        operational_status(state.lifecycle),
        crate::tui::theme::OperationalStatus::Cancelled
    );
}

#[test]
fn cancellation_that_outlives_the_deadline_is_reported_as_escalated() {
    let mut state = AppState {
        lifecycle: RunLifecycleState::Cancelling,
        ..AppState::default()
    };

    reduce(
        &mut state,
        AppAction::CancellationSettled { escalated: true },
    );

    assert_eq!(state.lifecycle, RunLifecycleState::TerminationEscalated);
    assert_eq!(
        operational_status(state.lifecycle),
        crate::tui::theme::OperationalStatus::Failed
    );
}
#[test]
fn launcher_credential_input_is_never_rendered_by_debug() {
    let mut state = AppState {
        launcher: crate::tui::state::LauncherState {
            open: true,
            focused_field: crate::tui::state::LauncherField::Credential,
            ..crate::tui::state::LauncherState::default()
        },
        ..AppState::default()
    };

    for ch in "canary-9f3".chars() {
        reduce(&mut state, AppAction::User(UserAction::InputChar(ch)));
    }

    let rendered = format!("{state:?}");
    assert!(
        !rendered.contains("canary-9f3"),
        "session credential must never appear in debug output"
    );
    assert_eq!(state.launcher.credential_input.char_count(), 10);
}

#[test]
fn connection_test_is_requested_with_the_entered_model() {
    let mut state = AppState {
        launcher: crate::tui::state::LauncherState {
            open: true,
            focused_field: crate::tui::state::LauncherField::TestConnection,
            model_input: "test-model".to_owned(),
            ..crate::tui::state::LauncherState::default()
        },
        ..AppState::default()
    };

    let effects = reduce(&mut state, AppAction::User(UserAction::Activate));

    assert_eq!(state.launcher.connection, ConnectionOutcome::Testing);
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, AppEffect::TestConnection { spec, .. } if spec.model == "test-model")),
        "expected a connection test effect for the entered model"
    );
}

#[test]
fn mission_without_a_model_reports_an_explicit_error() {
    let mut state = AppState {
        launcher: crate::tui::state::LauncherState {
            open: true,
            focused_field: crate::tui::state::LauncherField::StartButton,
            mode: crate::events::DiagnosticRunMode::AgenticInvestigation,
            ..crate::tui::state::LauncherState::default()
        },
        ..AppState::default()
    };

    let effects = reduce(&mut state, AppAction::User(UserAction::Activate));

    assert_eq!(effects.len(), 0);
    let message = state
        .launcher
        .error_message
        .as_deref()
        .expect("missing model must be reported");
    assert!(
        message.contains("model"),
        "error should name the missing model, got: {message}"
    );
}
#[test]
fn discovered_models_prefill_and_cycle_the_model_field() {
    let mut state = AppState::default();
    state.launcher.open = true;
    state.launcher.focused_field = LauncherField::Model;

    let _ = reduce(
        &mut state,
        AppAction::ModelsDiscovered(vec!["alpha-model".to_owned(), "beta-model".to_owned()]),
    );
    assert_eq!(state.launcher.model_input, "alpha-model");
    assert_eq!(state.launcher.discovered_models.len(), 2);

    let _ = reduce(&mut state, AppAction::User(UserAction::MoveRight));
    assert_eq!(state.launcher.model_input, "beta-model");

    let _ = reduce(
        &mut state,
        AppAction::ModelDiscoveryFailed("provider rejected the request".to_owned()),
    );
    let error = state
        .launcher
        .discovery_error
        .as_deref()
        .expect("discovery failure recorded");
    assert!(error.contains("rejected"), "unexpected message: {error}");
}
#[test]
fn entered_model_keeps_the_configured_endpoint_and_credential_source() {
    let config = crate::config::AppConfig {
        models: crate::config::ModelRoutingConfig {
            kommandant: Some(ModelSpec {
                provider: ProviderKind::Anthropic,
                model: "configured-model".to_owned(),
                base_url: Some("https://gateway.example.com/v1".to_owned()),
                api_key_env: Some("GATEWAY_KEY".to_owned()),
            }),
            ..crate::config::ModelRoutingConfig::default()
        },
        ..crate::config::AppConfig::default()
    };
    let mut state = AppState {
        config: Some(config),
        ..AppState::default()
    };
    state.launcher.provider = ProviderKind::Anthropic;
    state.launcher.model_input = "operator-model".to_owned();

    let spec = launcher_model_spec(&state).expect("model resolved");
    assert_eq!(spec.model, "operator-model");
    assert_eq!(
        spec.base_url.as_deref(),
        Some("https://gateway.example.com/v1"),
        "a model override must not discard the configured endpoint"
    );
    assert_eq!(spec.api_key_env.as_deref(), Some("GATEWAY_KEY"));

    state.launcher.provider = ProviderKind::Ollama;
    let spec = launcher_model_spec(&state).expect("model resolved");
    assert_eq!(
        spec.base_url, None,
        "another provider must not inherit an endpoint it does not own"
    );
}

#[test]
fn changing_the_provider_invalidates_route_verification() {
    let mut state = AppState::default();
    state.launcher.open = true;
    state.launcher.focused_field = LauncherField::Provider;
    state.launcher.connection = ConnectionOutcome::Reachable;
    state.launcher.discovered_models = vec!["a".to_owned()];

    let _ = reduce(&mut state, AppAction::User(UserAction::MoveRight));

    assert_eq!(state.launcher.connection, ConnectionOutcome::NotTested);
    assert_eq!(state.launcher.discovered_models.len(), 0);
}

#[test]
fn specialist_filter_and_detail_scroll_work_in_findings_view() {
    let mut state = AppState {
        active_view: WorkbenchView::Findings,
        launcher: crate::tui::state::LauncherState {
            open: false,
            ..crate::tui::state::LauncherState::default()
        },
        ..AppState::default()
    };

    let _ = reduce(&mut state, AppAction::User(UserAction::ScrollDetailDown));
    assert_eq!(state.finding_detail_scroll, 3);
    let _ = reduce(&mut state, AppAction::User(UserAction::ScrollDetailUp));
    assert_eq!(state.finding_detail_scroll, 0);

    assert!(state.finding_filter.dwarf.is_none());
    let _ = reduce(
        &mut state,
        AppAction::User(UserAction::CycleSpecialistFilter),
    );
    assert!(state.finding_filter.dwarf.is_some());
    assert_eq!(state.finding_detail_scroll, 0);
}

#[test]
fn export_html_report_requests_html_save_path() {
    let target = crate::domain::AuditTarget::parse(
        "https://example.com/",
        crate::domain::TargetPolicy::PublicOnly,
    )
    .unwrap();
    let snap = crate::domain::EvidenceSnapshot {
        target,
        captured_at_unix_secs: 1_700_000_000,
        http: crate::domain::CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        tls: crate::domain::CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        browser: crate::domain::CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        lighthouse: crate::domain::CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        axe: crate::domain::CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        external_links: crate::domain::CollectorOutcome::default(),
        user_agent_comparisons: crate::domain::CollectorOutcome::default(),
    };
    let mut state = AppState {
        audit_report: Some(crate::analysis::run_all(&snap)),
        launcher: crate::tui::state::LauncherState {
            open: false,
            ..crate::tui::state::LauncherState::default()
        },
        ..AppState::default()
    };
    let effs = reduce(&mut state, AppAction::User(UserAction::ExportHtmlReport));
    assert_eq!(
        effs,
        vec![AppEffect::SaveReport(PathBuf::from("nzw-report.html"))]
    );
    let md_effs = reduce(
        &mut state,
        AppAction::User(UserAction::ExportHandoffMarkdown),
    );
    assert_eq!(
        md_effs,
        vec![AppEffect::SaveReport(PathBuf::from("nzw-handoff.md"))]
    );
}

#[test]
fn esc_in_evidence_returns_to_findings() {
    let mut state = AppState {
        active_view: WorkbenchView::Evidence,
        launcher: crate::tui::state::LauncherState {
            open: false,
            ..crate::tui::state::LauncherState::default()
        },
        ..AppState::default()
    };
    let _ = reduce(&mut state, AppAction::User(UserAction::BackOrClose));
    assert_eq!(state.active_view, WorkbenchView::Findings);
}

#[test]
fn overview_opens_executive_brief_and_jumps_to_specialist_findings() {
    let mut state = AppState {
        active_view: WorkbenchView::Overview,
        launcher: crate::tui::state::LauncherState {
            open: false,
            ..crate::tui::state::LauncherState::default()
        },
        ..AppState::default()
    };

    let _ = reduce(&mut state, AppAction::User(UserAction::MoveDown));
    assert_eq!(state.selected_brigade_index, 1);

    let _ = reduce(&mut state, AppAction::User(UserAction::Activate));
    assert!(state.overview_brief_open);

    let expected_dwarf = state.brigade_rows[1].dwarf_id;
    let _ = reduce(&mut state, AppAction::User(UserAction::Activate));
    assert!(!state.overview_brief_open);
    assert_eq!(state.active_view, WorkbenchView::Findings);
    assert_eq!(state.finding_filter.dwarf, Some(expected_dwarf));

    let signals = state.eaa_wcag_signals();
    assert_eq!(signals.len(), 6);
    assert!(signals.iter().all(|s| matches!(
        s.status,
        crate::tui::state::EaaSignalStatus::ManualOrUnverified
    )));
}

#[test]
fn quit_during_running_requires_confirmation() {
    let mut state = AppState {
        lifecycle: RunLifecycleState::Running,
        launcher: crate::tui::state::LauncherState {
            open: false,
            ..crate::tui::state::LauncherState::default()
        },
        ..AppState::default()
    };

    let first = reduce(&mut state, AppAction::User(UserAction::Quit));
    assert_eq!(first.len(), 0);
    assert!(!state.should_quit);
    assert!(state.quit_armed);

    let second = reduce(&mut state, AppAction::User(UserAction::Quit));
    assert!(state.should_quit);
    assert!(second.contains(&AppEffect::CancelActiveRun));
    assert!(second.contains(&AppEffect::Quit));
}

fn workbench() -> AppState {
    let mut state = AppState::default();
    state.launcher.open = false;
    state
}

#[test]
fn theme_and_glyph_toggles_cycle_and_report_the_new_mode() {
    let mut state = workbench();
    let start = state.theme.mode;
    reduce(&mut state, AppAction::User(UserAction::CycleTheme));
    assert_ne!(state.theme.mode, start);
    assert!(state.status_message.starts_with("Theme mode:"));

    let glyphs = state.theme.glyphs;
    reduce(&mut state, AppAction::User(UserAction::ToggleAscii));
    assert_ne!(state.theme.glyphs, glyphs);
    assert!(state.status_message.starts_with("Glyph mode:"));
}

#[test]
fn search_input_edits_the_query_and_enter_closes_the_bar() {
    let mut state = workbench();
    reduce(&mut state, AppAction::User(UserAction::OpenSearch));
    assert!(state.search_focused);
    assert_eq!(state.active_view, WorkbenchView::Findings);

    reduce(&mut state, AppAction::User(UserAction::InputChar('c')));
    reduce(&mut state, AppAction::User(UserAction::InputChar('s')));
    assert_eq!(state.finding_filter.search_query, "cs");
    reduce(&mut state, AppAction::User(UserAction::InputBackspace));
    assert_eq!(state.finding_filter.search_query, "c");
    reduce(&mut state, AppAction::User(UserAction::InputClear));
    assert_eq!(state.finding_filter.search_query, "");

    reduce(&mut state, AppAction::User(UserAction::Activate));
    assert!(!state.search_focused);
}

#[test]
fn left_and_right_move_evidence_categories_but_views_elsewhere() {
    let mut state = workbench();
    state.active_view = WorkbenchView::Evidence;
    let category = state.evidence_category;
    reduce(&mut state, AppAction::User(UserAction::MoveRight));
    assert_eq!(state.evidence_category, category.next());
    assert_eq!(state.active_view, WorkbenchView::Evidence);
    reduce(&mut state, AppAction::User(UserAction::MoveLeft));
    assert_eq!(state.evidence_category, category);

    state.active_view = WorkbenchView::Findings;
    let view = state.active_view;
    reduce(&mut state, AppAction::User(UserAction::MoveRight));
    assert_eq!(state.active_view, view.next());
}

#[test]
fn saving_without_a_report_explains_instead_of_requesting_a_write() {
    let mut state = workbench();
    let effects = reduce(&mut state, AppAction::User(UserAction::SaveCurrentReport));
    assert_eq!(effects, Vec::<AppEffect>::new());
    assert!(
        state
            .status_message
            .contains("No AuditReport available to save")
    );
}

fn run_summary(id: &str, application: &str, at: u64) -> nzw_contracts::workbench::RunSummaryView {
    nzw_contracts::workbench::RunSummaryView {
        run: nzw_contracts::workbench::RunRef(id.to_owned()),
        application: application.to_owned(),
        seed_url: format!("{application}/"),
        recorded_at_unix_secs: at,
        complete: true,
        discovered_urls: 3,
        overall: None,
        acceptance: None,
    }
}

fn plain_state() -> AppState {
    let mut state = AppState::default();
    state.launcher.open = false;
    state
}

#[test]
fn opening_the_runs_view_reads_the_store_every_time_and_other_views_read_nothing() {
    let mut state = plain_state();
    let effects = reduce(
        &mut state,
        AppAction::User(UserAction::SelectView(WorkbenchView::Runs)),
    );
    assert_eq!(effects, [AppEffect::ReadSites]);
    assert_eq!(state.active_view, WorkbenchView::Runs);
    assert_eq!(state.runs.sites, crate::tui::state::Read::Reading);

    let none = reduce(
        &mut state,
        AppAction::User(UserAction::SelectView(WorkbenchView::Findings)),
    );
    assert_eq!(none.len(), 0);
    // The tab key reaches the Runs view too, and asks the same.
    state.active_view = WorkbenchView::System;
    let tabbed = reduce(&mut state, AppAction::User(UserAction::NextView));
    assert_eq!(tabbed, [AppEffect::ReadSites]);
    assert_eq!(WorkbenchView::Runs.next(), WorkbenchView::Overview);
    assert_eq!(WorkbenchView::Overview.prev(), WorkbenchView::Runs);
}

#[test]
fn the_operator_goes_from_a_site_to_a_run_to_its_findings_and_back_with_escape() {
    let mut state = plain_state();
    reduce(
        &mut state,
        AppAction::User(UserAction::SelectView(WorkbenchView::Runs)),
    );
    reduce(
        &mut state,
        AppAction::SitesRead(Ok(vec![
            run_summary("z1", "https://z.test", 90),
            run_summary("x2", "https://x.test", 80),
            run_summary("x1", "https://x.test", 60),
        ])),
    );
    assert_eq!(state.runs.site_list().len(), 2);

    reduce(&mut state, AppAction::User(UserAction::MoveDown));
    assert_eq!(
        state.runs.current_site().map(|s| s.application.as_str()),
        Some("https://x.test")
    );
    let into_site = reduce(&mut state, AppAction::User(UserAction::Activate));
    assert_eq!(into_site.len(), 0, "a site opens its runs without reading");
    reduce(&mut state, AppAction::User(UserAction::MoveDown));
    let into_run = reduce(&mut state, AppAction::User(UserAction::Activate));
    assert_eq!(
        into_run,
        [AppEffect::ReadRun(nzw_contracts::workbench::RunRef(
            "x1".to_owned()
        ))]
    );
    assert_eq!(state.runs.level, crate::tui::state::RunsLevel::Findings);

    reduce(&mut state, AppAction::User(UserAction::BackOrClose));
    assert_eq!(state.runs.level, crate::tui::state::RunsLevel::Runs);
    reduce(&mut state, AppAction::User(UserAction::BackOrClose));
    assert_eq!(state.runs.level, crate::tui::state::RunsLevel::Sites);
    // Esc on the top level changes nothing else.
    reduce(&mut state, AppAction::User(UserAction::BackOrClose));
    assert_eq!(state.active_view, WorkbenchView::Runs);
}

#[test]
fn the_zero_key_selects_the_runs_view_and_does_not_leak_into_text_entry() {
    use crossterm::event::{KeyCode, KeyEvent};
    let state = plain_state();
    let key = KeyEvent::from(KeyCode::Char('0'));
    assert_eq!(
        crate::tui::keymap::translate_key_event(key, &state),
        Some(UserAction::SelectView(WorkbenchView::Runs))
    );
    let mut typing = plain_state();
    typing.search_focused = true;
    assert_eq!(
        crate::tui::keymap::translate_key_event(key, &typing),
        Some(UserAction::InputChar('0')),
        "a zero typed into the search bar is a character"
    );
}

#[test]
fn a_failed_read_is_kept_as_a_failure_and_never_as_an_empty_store() {
    let mut state = plain_state();
    reduce(&mut state, AppAction::SitesRead(Err("disk".to_owned())));
    assert_eq!(
        state.runs.sites,
        crate::tui::state::Read::Failed("disk".to_owned())
    );
    assert_eq!(state.runs.site_list().len(), 0);
}

#[test]
fn launching_a_new_run_clears_stale_artefacts_and_refuses_stale_export() {
    let mut state = plain_state();
    state.launcher.open = true;
    state.launcher.target_input = String::from("https://example.org/");
    state.audit_report = Some(crate::analysis::AuditReport {
        schema_version: crate::analysis::REPORT_SCHEMA_VERSION.to_owned(),
        target: crate::domain::AuditTarget::parse(
            "https://previous.example/",
            crate::domain::TargetPolicy::PublicOnly,
        )
        .unwrap(),
        captured_at_unix_secs: 1,
        http: crate::domain::CollectorOutcome::Skipped {
            reason: String::from("test"),
        },
        level2_collectors: Vec::new(),
        rendered_history: None,
        analysers: Vec::new(),
        summary: crate::analysis::AuditSummary::default(),
        ai_synthesis: None,
        store_error: None,
        cancelled: false,
    });
    state.lifecycle = RunLifecycleState::Failed;

    let save_effects = reduce(&mut state, AppAction::User(UserAction::SaveCurrentReport));
    assert!(
        save_effects.is_empty(),
        "failed run context must refuse report export"
    );

    let effects = reduce(&mut state, AppAction::User(UserAction::Activate));
    assert!(matches!(effects.as_slice(), [AppEffect::StartRun(_)]));
    assert!(state.audit_report.is_none());
    assert!(state.crawl_summary.is_none());
    assert!(state.snapshot.is_none());
    assert_ne!(state.quality_verdict_summary().0, "PASS");
}

#[test]
fn stale_events_from_another_run_id_are_ignored() {
    let mut state = plain_state();
    state.active_run_id = Some(String::from("run-new"));
    state.lifecycle = RunLifecycleState::Running;
    let old_event = crate::events::DiagnosticEvent {
        run_id: crate::events::RunId::new("run-old"),
        sequence: 1,
        elapsed_ms: 5,
        dropped_progress_events: 0,
        dropped_events: 0,
        context: crate::events::EventContext::new(),
        payload: crate::events::DiagnosticEventPayload::RunCompleted {
            summary: String::from("old run finished"),
        },
    };
    reduce(&mut state, AppAction::Diagnostic(Box::new(old_event)));
    assert_eq!(state.active_run_id.as_deref(), Some("run-new"));
    assert_eq!(state.lifecycle, RunLifecycleState::Running);
    assert_eq!(state.system_metrics.total_events_received, 0);
}

#[test]
fn w1_w2_lifecycle_reset_and_pre_validation_preserve_honest_state() {
    let mut state = plain_state();
    state.target_url = String::from("https://previous.example/");
    state.active_run_id = Some(String::from("run-a"));
    state.lifecycle = RunLifecycleState::Completed;
    state.audit_report = Some(crate::analysis::AuditReport {
        schema_version: crate::analysis::REPORT_SCHEMA_VERSION.to_owned(),
        target: crate::domain::AuditTarget::parse(
            "https://previous.example/",
            crate::domain::TargetPolicy::PublicOnly,
        )
        .unwrap(),
        captured_at_unix_secs: 1,
        http: crate::domain::CollectorOutcome::Skipped {
            reason: String::from("test"),
        },
        level2_collectors: Vec::new(),
        rendered_history: None,
        analysers: Vec::new(),
        summary: crate::analysis::AuditSummary::default(),
        ai_synthesis: None,
        store_error: None,
        cancelled: false,
    });
    state.regression = Some(crate::persistence::RegressionReport {
        baseline_target: String::from("https://previous.example/"),
        current_target: String::from("https://previous.example/"),
        baseline_captured_at_unix_secs: 1,
        current_captured_at_unix_secs: 2,
        not_comparable_reason: None,
        rendered_text: None,
        new_findings: Vec::new(),
        persisting_findings: Vec::new(),
        resolved_findings: Vec::new(),
        unverified_findings: Vec::new(),
        changed_findings: Vec::new(),
        worsened_findings: Vec::new(),
        improved_findings: Vec::new(),
        reintroduced_findings: Vec::new(),
        summary: crate::persistence::RegressionSummary::default(),
    });

    // W2: Invalid model for agentic investigation must NOT wipe run A.
    state.launcher.open = true;
    state.launcher.mode = crate::events::DiagnosticRunMode::AgenticInvestigation;
    state.launcher.target_input = String::from("https://next.example/");
    state.launcher.model_input.clear();
    let effects = reduce(&mut state, AppAction::User(UserAction::Activate));
    assert_eq!(effects.len(), 0);
    assert!(state.launcher.open);
    assert_eq!(state.target_url, "https://previous.example/");
    assert_eq!(state.lifecycle, RunLifecycleState::Completed);
    assert!(state.audit_report.is_some());
    assert!(state.regression.is_some());

    // W1: Failed or cancelled lifecycle outranks an attached audit report.
    state.lifecycle = RunLifecycleState::Failed;
    assert_eq!(state.quality_verdict_summary().0, "ERROR");
    state.lifecycle = RunLifecycleState::Cancelled;
    assert_eq!(state.quality_verdict_summary().0, "CANCEL");

    // W1/W2: A new RunStarted after a terminal run adopts run B and clears prior artefacts/regression.
    let started = crate::events::DiagnosticEvent {
        run_id: crate::events::RunId::new("run-b"),
        sequence: 1,
        elapsed_ms: 0,
        dropped_progress_events: 0,
        dropped_events: 0,
        context: crate::events::EventContext::new(),
        payload: crate::events::DiagnosticEventPayload::RunStarted {
            mode: crate::events::DiagnosticRunMode::DeterministicCheck,
            target: String::from("https://next.example/"),
        },
    };
    reduce(&mut state, AppAction::Diagnostic(Box::new(started)));
    assert_eq!(state.active_run_id.as_deref(), Some("run-b"));
    assert_eq!(state.target_url, "https://next.example/");
    assert!(state.audit_report.is_none());
    assert!(state.regression.is_none());
}

#[test]
fn billable_invocation_test_emits_test_invocation_effect() {
    let mut state = AppState {
        launcher: crate::tui::state::LauncherState {
            open: true,
            focused_field: LauncherField::TestInvocation,
            model_input: "test-model".to_owned(),
            ..crate::tui::state::LauncherState::default()
        },
        ..AppState::default()
    };

    let effects = reduce(&mut state, AppAction::User(UserAction::Activate));

    assert_eq!(state.launcher.connection, ConnectionOutcome::Testing);
    assert!(
        state.status_message.contains("billable"),
        "expected billable warning in status message, got: {}",
        state.status_message
    );
    assert!(
        effects.iter().any(
            |effect| matches!(effect, AppEffect::TestInvocation { spec, .. } if spec.model == "test-model")
        ),
        "expected TestInvocation effect"
    );
}

#[test]
fn cancelling_in_flight_connection_test_marks_cancelled_and_discards_stale_result() {
    let mut state = AppState {
        launcher: crate::tui::state::LauncherState {
            open: true,
            focused_field: LauncherField::TestConnection,
            model_input: "test-model".to_owned(),
            ..crate::tui::state::LauncherState::default()
        },
        ..AppState::default()
    };

    let start_effects = reduce(&mut state, AppAction::User(UserAction::Activate));
    assert!(matches!(
        start_effects.as_slice(),
        [AppEffect::TestConnection { .. }]
    ));
    assert_eq!(state.launcher.connection, ConnectionOutcome::Testing);

    let cancel_effects = reduce(&mut state, AppAction::User(UserAction::BackOrClose));
    assert_eq!(cancel_effects, vec![AppEffect::CancelConnectionTest]);
    assert_eq!(state.launcher.connection, ConnectionOutcome::Cancelled);
    assert!(
        state.launcher.open,
        "first Esc cancels probe without closing"
    );

    let _ = reduce(
        &mut state,
        AppAction::ConnectionTested(ConnectionOutcome::Reachable),
    );
    assert_eq!(
        state.launcher.connection,
        ConnectionOutcome::Cancelled,
        "stale result after cancellation must be discarded"
    );
}

#[test]
fn approval_modal_emits_live_operator_command_effects() {
    use crate::investigation::OperatorCommand;
    use crate::investigation::acquisition::{IntentState, SteeringAction};
    use crate::investigation::catalogue::SafetyTier;
    use crate::investigation::escalation::{
        ApprovalActionType, ApprovalRequest, ApprovalSpec, DecisionOutcome, ScopeDiff,
    };
    use crate::tui::state::IntentControlRow;

    let spec = ApprovalSpec {
        action_type: ApprovalActionType::ActiveProbe,
        origin: "https://example.org".to_owned(),
        method: "GET".to_owned(),
        path_prefixes: vec!["/admin".to_owned()],
        estimated_requests: 1,
        max_duration_secs: 10,
        probe_file_diff: None,
    };
    let mut req = ApprovalRequest {
        approval_id: "apr-live-1".to_owned(),
        intent_id: "acq-0009".to_owned(),
        hypothesis_id: None,
        spec,
        spec_sha256: String::new(),
        scope_diff: ScopeDiff {
            current_origin: "https://example.org".to_owned(),
            requested_origin: "https://example.org".to_owned(),
            origin_changed: false,
            requested_path_prefixes: vec!["/admin".to_owned()],
        },
        context_note: None,
        created_at_unix_secs: 1_700_000_000,
    };
    req.spec_sha256 = req.recomputed_spec_sha256();

    let mut state = AppState::default();
    state.approvals.modal_open = true;
    state.approvals.operator_principal = "operator-a".to_owned();
    state.approvals.pending.push(req);
    state.approvals.intents.push(IntentControlRow {
        intent_id: "acq-0009".to_owned(),
        state: IntentState::Authorised,
        rung: SafetyTier::L1,
        priority: 50,
        content_version: 3,
        reason: "follow up".to_owned(),
        paused: false,
        cancelled: false,
    });

    let approve_effects = reduce(
        &mut state,
        AppAction::User(UserAction::ApproveSelectedRequest),
    );
    assert!(matches!(
        approve_effects.as_slice(),
        [AppEffect::SendOperatorCommand(
            OperatorCommand::ApprovalDecision {
                approval_id,
                principal,
                outcome: DecisionOutcome::Approved,
                ..
            }
        )] if approval_id == "apr-live-1" && principal == "operator-a"
    ));

    let prio_effects = reduce(
        &mut state,
        AppAction::User(UserAction::SteerIntentPrioritise),
    );
    assert_eq!(
        prio_effects,
        vec![AppEffect::SendOperatorCommand(OperatorCommand::Steer(
            SteeringAction::Reprioritise {
                intent_id: "acq-0009".to_owned(),
                expected_version: 3,
                priority: 60,
            }
        ))]
    );

    let cancel_effects = reduce(&mut state, AppAction::User(UserAction::SteerIntentCancel));
    assert_eq!(
        cancel_effects,
        vec![AppEffect::SendOperatorCommand(OperatorCommand::Steer(
            SteeringAction::Cancel {
                intent_id: "acq-0009".to_owned(),
                expected_version: 4,
            }
        ))]
    );
}

#[test]
fn approval_modal_emits_live_pause_and_resume_effects() {
    use crate::investigation::OperatorCommand;
    use crate::investigation::acquisition::{IntentState, SteeringAction};
    use crate::investigation::catalogue::SafetyTier;
    use crate::tui::state::IntentControlRow;

    let mut state = AppState::default();
    state.approvals.modal_open = true;
    state.approvals.intents.push(IntentControlRow {
        intent_id: "acq-0010".to_owned(),
        state: IntentState::Authorised,
        rung: SafetyTier::L1,
        priority: 50,
        content_version: 2,
        reason: "follow up".to_owned(),
        paused: false,
        cancelled: false,
    });

    let pause_effects = reduce(
        &mut state,
        AppAction::User(UserAction::SteerIntentTogglePause),
    );
    assert_eq!(
        pause_effects,
        vec![AppEffect::SendOperatorCommand(OperatorCommand::Steer(
            SteeringAction::Pause {
                intent_id: "acq-0010".to_owned(),
                expected_version: 2,
            }
        ))]
    );
    let resume_effects = reduce(
        &mut state,
        AppAction::User(UserAction::SteerIntentTogglePause),
    );
    assert_eq!(
        resume_effects,
        vec![AppEffect::SendOperatorCommand(OperatorCommand::Steer(
            SteeringAction::Resume {
                intent_id: "acq-0010".to_owned(),
                expected_version: 3,
            }
        ))]
    );
}
