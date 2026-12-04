//! Frame chrome: header, navigation bar, footer and layout helpers.

use crate::brigade::MOTTO;
use crate::tui::state::{AppState, WorkbenchView, operational_status};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use super::{MIN_TERMINAL_HEIGHT, MIN_TERMINAL_WIDTH};

pub(super) fn render_minimum_size_fallback(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let msg = format!(
        "Terminal too small ({}x{}). Resize to at least {}x{} for Zwergenleitstand. Press q to quit.",
        area.width, area.height, MIN_TERMINAL_WIDTH, MIN_TERMINAL_HEIGHT
    );
    let paragraph = Paragraph::new(msg)
        .style(state.theme.warning_style())
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

pub(super) fn render_header(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let secs = state.system_metrics.elapsed_ms / 1000;
    let mins = secs / 60;
    let rem_secs = secs % 60;
    let status = operational_status(state.lifecycle);

    let line1 = Line::from(vec![
        Span::styled(
            " NETZZWERGENWACHT / ZWERGENLEITSTAND ",
            state.theme.title_style(),
        ),
        Span::styled(format!("— {MOTTO} "), state.theme.muted_style()),
        Span::raw("  "),
        Span::styled(
            format!("[{}]", status.label()),
            state.theme.status_style(status),
        ),
        Span::raw("  "),
        Span::styled(
            format!("{mins:02}:{rem_secs:02}"),
            state.theme.primary_style(),
        ),
    ]);

    let line2 = Line::from(vec![
        Span::styled(" Target: ", state.theme.muted_style()),
        Span::styled(&state.target_url, state.theme.primary_style()),
        Span::styled("   Mode: ", state.theme.muted_style()),
        Span::styled(state.run_mode.label(), state.theme.title_style()),
        Span::styled("   Findings: ", state.theme.muted_style()),
        Span::styled(
            state.findings.len().to_string(),
            state.theme.primary_style(),
        ),
    ]);

    let block = Block::default()
        .borders(Borders::BOTTOM)
        .border_style(state.theme.border_style(false));
    let paragraph = Paragraph::new(vec![line1, line2]).block(block);
    frame.render_widget(paragraph, area);
}

pub(super) fn render_navigation_bar(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let mut spans = Vec::with_capacity(WorkbenchView::ALL.len() * 2);
    for view in WorkbenchView::ALL {
        let is_active = view == state.active_view;
        let label = if area.width < 110 {
            match view {
                WorkbenchView::Overview => "1:Ovr",
                WorkbenchView::Brigade => "2:Brg",
                WorkbenchView::Targets => "3:Tgt",
                WorkbenchView::Findings => "4:Fnd",
                WorkbenchView::Evidence => "5:Evd",
                WorkbenchView::Investigation => "6:Inv",
                WorkbenchView::Topology => "7:Top",
                WorkbenchView::History => "8:Hst",
                WorkbenchView::System => "9:Sys",
                WorkbenchView::Runs => "0:Run",
            }
        } else {
            view.label()
        };
        let style = if is_active {
            state.theme.selected_style()
        } else {
            state.theme.primary_style()
        };
        spans.push(Span::styled(format!(" {label} "), style));
        spans.push(Span::styled("│", state.theme.muted_style()));
    }
    let block = Block::default()
        .borders(Borders::BOTTOM)
        .border_style(state.theme.border_style(false));
    frame.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
}

pub(super) fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let line1 = if state.search_focused {
        Line::from(vec![
            Span::styled(" SEARCH / FILTER: ", state.theme.title_style()),
            Span::styled(
                &state.finding_filter.search_query,
                state.theme.primary_style(),
            ),
            Span::styled(
                "_  (Enter/Esc finish, Ctrl+U clear)",
                state.theme.muted_style(),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(" STATUS: ", state.theme.muted_style()),
            Span::styled(&state.status_message, state.theme.primary_style()),
        ])
    };

    let line2 = Line::from(vec![Span::styled(
        " 0-9/Tab:View  j/k:Move  Enter:Inspect  /:Search  s:Sort  v:Severity  n:Launcher  w:Save  c:Cancel  ?:Help  q:Quit",
        state.theme.muted_style(),
    )]);

    frame.render_widget(Paragraph::new(vec![line1, line2]), area);
}

pub(super) fn centred_rect(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width.saturating_sub(2));
    let h = height.min(area.height.saturating_sub(2));
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}
