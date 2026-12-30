use super::render;
use crate::tui::state::{
    AppState, EvidenceCategory, TargetInspectionState, TargetSurfaceRow, WorkbenchView,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn target_row(index: usize) -> TargetSurfaceRow {
    TargetSurfaceRow {
        display_url: format!("https://example.org/page-{index:03}"),
        discovery_source: String::from("crawl"),
        depth: 1,
        page_type: String::from("Unknown"),
        http_status: Some(200),
        state: TargetInspectionState::Completed,
        evidence_summary: String::from("Source"),
        findings_count: None,
    }
}

#[test]
fn target_selection_scrolls_into_view_instead_of_being_clipped() {
    let mut state = AppState::default();
    state.launcher.open = false;
    state.active_view = WorkbenchView::Targets;
    state.target_rows = (0..80).map(target_row).collect();
    state.selected_target_index = 75;

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal.draw(|frame| render(frame, &state)).expect("draw");
    let text = buffer_text(&terminal);

    assert!(
        text.contains("page-075"),
        "the selected row must be visible after scrolling past the viewport"
    );
    assert!(
        !text.contains("page-000"),
        "the first row must have scrolled off once the selection moved far past it"
    );
}

#[test]
fn a_short_list_still_starts_at_the_top() {
    let mut state = AppState::default();
    state.launcher.open = false;
    state.active_view = WorkbenchView::Targets;
    state.target_rows = (0..3).map(target_row).collect();
    state.selected_target_index = 2;

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal.draw(|frame| render(frame, &state)).expect("draw");
    let text = buffer_text(&terminal);

    assert!(text.contains("page-000"), "buffer was:\n{text}");
    assert!(text.contains("page-002"), "buffer was:\n{text}");
}

#[test]
fn evidence_family_bar_keeps_the_selected_family_visible() {
    let mut state = AppState::default();
    state.launcher.open = false;
    state.active_view = WorkbenchView::Evidence;
    state.evidence_category = EvidenceCategory::ALL[EvidenceCategory::ALL.len() - 1];

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal.draw(|frame| render(frame, &state)).expect("draw");
    let text = buffer_text(&terminal);

    let label = state.evidence_category.label();
    assert!(
        text.contains(label),
        "the selected evidence family `{label}` must be rendered, not clipped off the bar"
    );
    assert!(
        text.contains(&format!("/{})", EvidenceCategory::ALL.len())),
        "the bar must state which family of how many is selected"
    );
}

fn finding_row(index: usize, severity: crate::domain::Severity) -> crate::tui::state::FindingRow {
    crate::tui::state::FindingRow {
        index,
        dwarf_id: crate::brigade::DwarfId::Sicherheits,
        rule_id: format!("sec.rule.{index}"),
        severity,
        confidence: crate::domain::Confidence::High,
        evidence_level: crate::domain::EvidenceLevel::Source,
        target_url: String::from("https://example.org/"),
        title: format!("Finding number {index}"),
        description: String::new(),
        recommendation: String::new(),
        evidence_refs: Vec::new(),
        primary_evidence_category: EvidenceCategory::Http,
    }
}

/// Renders the overview with blockers, activity and targets so panel content is characterised.
fn overview_text(width: u16, height: u16, with_data: bool) -> String {
    let mut state = AppState::default();
    state.launcher.open = false;
    state.active_view = WorkbenchView::Overview;
    if with_data {
        state.target_rows = (0..4).map(target_row).collect();
        state.findings = vec![
            finding_row(0, crate::domain::Severity::Critical),
            finding_row(1, crate::domain::Severity::High),
            finding_row(2, crate::domain::Severity::Low),
        ];
        state.push_activity("first event");
        state.push_activity("second event");
    }
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("terminal");
    terminal.draw(|frame| render(frame, &state)).expect("draw");
    buffer_text(&terminal)
}

#[test]
fn overview_shows_blockers_gate_and_activity() {
    let text = overview_text(160, 50, true);
    assert!(text.contains("Release Gate: BLOCKED (1 Critical, 1 High)"));
    assert!(text.contains("Top Blockers"));
    assert!(text.contains("Finding number 0"));
    assert!(text.contains("Pages: 4/4 inspected"));
    assert!(text.contains("second event"));
    assert!(text.contains("EAA / WCAG 2.1 AA (Automated Signals"));
}

#[test]
fn empty_overview_is_honest_about_missing_data() {
    let text = overview_text(160, 50, false);
    assert!(text.contains("Release Gate: NOT CLEAR (NOT RUN)"));
    assert!(text.contains("Checks: 0 evaluated"));
    assert!(text.contains("No diagnostic events recorded yet"));
    assert!(text.contains("Scope: Single-target inspection"));
}

#[test]
fn launcher_shows_validation_error_instead_of_key_hints() {
    let mut state = AppState::default();
    state.launcher.open = true;
    state.launcher.error_message = Some("bad url".to_owned());
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).expect("terminal");
    terminal.draw(|frame| render(frame, &state)).expect("draw");
    let text = buffer_text(&terminal);
    assert!(text.contains("Validation error: bad url"));
    assert!(!text.contains("Tab/Up/Down:Move"));
    assert!(text.contains("Level 2 axe-core A11y:"));
}

#[test]
fn the_system_view_lists_every_instrument_with_the_status_the_doctor_gives() {
    use crate::doctor::{DoctorCheck, DoctorStatus};

    let check = |id: &'static str, name: &'static str, status, hint: &str| DoctorCheck {
        id,
        name,
        status,
        detail: String::from("observed here"),
        hint: hint.to_owned(),
    };
    let mut state = AppState::default();
    state.launcher.open = false;
    state.active_view = WorkbenchView::System;
    state.instruments.tools = vec![
        check("chromium", "Chromium browser", DoctorStatus::Ready, ""),
        check(
            "vnu",
            "Nu HTML Checker",
            DoctorStatus::Optional,
            "install vnu",
        ),
    ];

    let mut terminal = Terminal::new(TestBackend::new(140, 40)).expect("terminal");
    terminal.draw(|frame| render(frame, &state)).expect("draw");
    let text = buffer_text(&terminal);

    assert!(text.contains("Chromium browser"), "{text}");
    assert!(text.contains("Nu HTML Checker"), "{text}");
    assert!(text.contains("optional"), "{text}");
    assert!(text.contains("hint: install vnu"), "{text}");
}

#[test]
fn launcher_modal_distinguishes_free_reachability_from_billable_invocation() {
    let mut state = AppState::default();
    state.launcher.open = true;

    let mut terminal = Terminal::new(TestBackend::new(100, 32)).expect("terminal");
    terminal.draw(|frame| render(frame, &state)).expect("draw");
    let text = buffer_text(&terminal);

    assert!(text.contains("Test reachability (free)"), "{text}");
    assert!(
        text.contains("Test model invocation (billable tokens!)"),
        "{text}"
    );
    assert!(text.contains("max 16 tokens"), "{text}");
}
