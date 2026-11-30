//! Brigade and targets views.

use crate::tui::sanitize::sanitize_line;
use crate::tui::state::AppState;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table, Wrap};

use super::overview::reconnaissance_coverage_lines;
use super::{fit_tail, window_start};

pub(super) fn render_brigade(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(11), Constraint::Length(8)])
        .split(area);

    frame.render_widget(specialist_table(state, chunks[0].height), chunks[0]);

    if let Some(selected) = state.brigade_rows.get(state.selected_brigade_index) {
        let detail_block = Block::default()
            .title(format!(" SELECTED SPECIALIST: {} ", selected.display_name))
            .borders(Borders::ALL)
            .border_style(state.theme.border_style(false));
        frame.render_widget(
            Paragraph::new(specialist_detail_lines(state, selected)).block(detail_block),
            chunks[1],
        );
    }
}

/// Windowed specialist registry table.
fn specialist_table(state: &AppState, height: u16) -> Table<'_> {
    let header = Row::new(vec![
        "Specialist",
        "Status",
        "Mode",
        "Checks",
        "Issues",
        "Activity",
    ])
    .style(state.theme.title_style());

    let window_size = usize::from(height.saturating_sub(4)).max(1);
    let start = window_start(state.selected_brigade_index, window_size);
    let rows: Vec<Row<'_>> = state
        .brigade_rows
        .iter()
        .enumerate()
        .skip(start)
        .take(window_size)
        .map(|(idx, b)| {
            let is_selected = idx == state.selected_brigade_index;
            let prefix = if is_selected {
                state.theme.glyphs.selection_indicator()
            } else {
                "  "
            };
            let mode_str = if b.is_agent_activity {
                "Agent LLM"
            } else {
                "Deterministic"
            };
            let checks_str = if b.checks_total > 0 {
                format!(
                    "{}/{} ({} skip)",
                    b.checks_passed + b.checks_failed,
                    b.checks_total,
                    b.checks_skipped
                )
            } else {
                String::from("-")
            };
            let style = if is_selected {
                state.theme.selected_style()
            } else {
                state.theme.primary_style()
            };
            Row::new(vec![
                format!("{prefix}{}", b.dwarf_id.labelled_name()),
                b.status.label().to_owned(),
                mode_str.to_owned(),
                checks_str,
                b.findings_count.to_string(),
                sanitize_line(&b.current_activity, 50),
            ])
            .style(style)
        })
        .collect();

    Table::new(
        rows,
        [
            Constraint::Length(24),
            Constraint::Length(10),
            Constraint::Length(14),
            Constraint::Length(18),
            Constraint::Length(8),
            Constraint::Min(20),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title(" DIE ZWERGENBRIGADE — SPECIALIST REGISTRY (Enter to filter findings) ")
            .borders(Borders::ALL)
            .border_style(state.theme.border_style(true)),
    )
}

/// Detail rows of the selected specialist.
fn specialist_detail_lines<'a>(
    state: &AppState,
    selected: &'a crate::tui::state::BrigadeActivityRow,
) -> Vec<Line<'a>> {
    vec![
        Line::from(vec![
            Span::styled(" Specialist:     ", state.theme.muted_style()),
            Span::styled(selected.dwarf_id.labelled_name(), state.theme.title_style()),
            Span::styled("   Role: ", state.theme.muted_style()),
            Span::styled(format!("{:?}", selected.role), state.theme.primary_style()),
            Span::styled("   Evidence level: ", state.theme.muted_style()),
            Span::styled(
                format!("{:?}", selected.required_evidence),
                state.theme.primary_style(),
            ),
        ]),
        Line::from(vec![
            Span::styled(" Responsibility: ", state.theme.muted_style()),
            Span::styled(selected.responsibility, state.theme.primary_style()),
        ]),
        Line::from(format!(
            " Checks:         {} total | {} passed | {} failed | {} skipped | {} inconclusive",
            selected.checks_total,
            selected.checks_passed,
            selected.checks_failed,
            selected.checks_skipped,
            selected.checks_inconclusive
        )),
        Line::from(format!(
            " Activity:       {} ({})",
            selected.current_activity,
            if selected.is_agent_activity {
                "LLM Specialist Reasoning"
            } else {
                "Deterministic Analyser"
            }
        )),
    ]
}

/// Windowed target table; the URL column takes whatever width the fixed columns leave.
fn target_table(state: &AppState, area: Rect) -> Table<'_> {
    let (height, width) = (area.height, area.width);
    let header =
        Row::new(vec!["State", "HTTP", "Depth", "URL", "Issues"]).style(state.theme.title_style());
    let window_size = usize::from(height.saturating_sub(4)).max(1);
    let start = window_start(state.selected_target_index, window_size);
    let url_width = usize::from(width.saturating_sub(2))
        .saturating_sub(10 + 6 + 6 + 8 + 4)
        .max(12);
    let rows: Vec<Row<'_>> = state
        .target_rows
        .iter()
        .enumerate()
        .skip(start)
        .take(window_size)
        .map(|(idx, row)| {
            let is_selected = idx == state.selected_target_index;
            let prefix = if is_selected {
                state.theme.glyphs.selection_indicator()
            } else {
                "  "
            };
            let http = row
                .http_status
                .map_or_else(|| String::from("---"), |c| c.to_string());
            let style = if is_selected {
                state.theme.selected_style()
            } else {
                state.theme.primary_style()
            };
            Row::new(vec![
                format!("{prefix}{}", row.state.label()),
                http,
                row.depth.to_string(),
                fit_tail(&row.display_url, url_width),
                row.findings_count
                    .map_or_else(|| String::from("—"), |n| n.to_string()),
            ])
            .style(style)
        })
        .collect();

    Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Min(24),
            Constraint::Length(8),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title(format!(
                " APPLICATION TARGET SURFACE ({} page(s)) ",
                state.target_rows.len()
            ))
            .borders(Borders::ALL)
            .border_style(state.theme.border_style(true)),
    )
}

/// Detail of the selected page followed by the reconnaissance coverage block.
fn target_detail_lines(state: &AppState) -> Vec<Line<'_>> {
    let mut lines = if let Some(selected) = state.target_rows.get(state.selected_target_index) {
        vec![
            Line::from(vec![
                Span::styled(" URL:       ", state.theme.muted_style()),
                Span::styled(&selected.display_url, state.theme.title_style()),
            ]),
            Line::from(format!(" Status:    {}", selected.state.label())),
            Line::from(format!(
                " HTTP Code: {}",
                selected
                    .http_status
                    .map_or_else(|| String::from("Not observed"), |c| c.to_string())
            )),
            Line::from(format!(" Source:    {}", selected.discovery_source)),
            Line::from(format!(" Depth:     {}", selected.depth)),
            Line::from(format!(" Page Type: {}", selected.page_type)),
            Line::from(format!(" Evidence:  {}", selected.evidence_summary)),
            Line::from(format!(
                " Findings:  {}",
                selected
                    .findings_count
                    .map_or_else(|| String::from("Not analysed"), |n| n.to_string())
            )),
        ]
    } else {
        vec![Line::from(Span::styled(
            " No targets inspected yet.",
            state.theme.muted_style(),
        ))]
    };
    lines.extend(reconnaissance_coverage_lines(state));
    lines
}

pub(super) fn render_targets(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let cols = if area.width >= 100 {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
            .split(area)
    };

    frame.render_widget(target_table(state, cols[0]), cols[0]);

    let detail_lines = target_detail_lines(state);

    let detail_block = Block::default()
        .title(" PAGE DETAILS ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(detail_lines)
            .block(detail_block)
            .wrap(Wrap { trim: false }),
        cols[1],
    );
}
