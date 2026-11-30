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
