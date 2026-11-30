//! Findings view.

use crate::tui::sanitize::sanitize_line;
use crate::tui::state::AppState;
use crate::tui::theme::Theme;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table, Wrap};

use super::evidence::lines::push_cargo_diagnostic_lines;

/// Windowed findings table keeping the selected row visible.
fn findings_table(state: &AppState, height: u16) -> Table<'_> {
    let total_visible = state.visible_finding_indices.len();
    let window_size = usize::from(height.saturating_sub(4)).max(1);
    let window_start = if state.selected_finding_pos >= window_size {
        state.selected_finding_pos + 1 - window_size
    } else {
        0
    };

    let header =
        Row::new(vec!["Sev", "Dwarf", "Rule ID", "Title"]).style(state.theme.title_style());
    let rows: Vec<Row<'_>> = state
        .visible_finding_indices
        .iter()
        .enumerate()
        .skip(window_start)
        .take(window_size)
        .filter_map(|(pos, &finding_idx)| {
            let f = state.findings.get(finding_idx)?;
            let is_selected = pos == state.selected_finding_pos;
            let prefix = if is_selected {
                state.theme.glyphs.selection_indicator()
            } else {
                "  "
            };
            let style = if is_selected {
                state.theme.selected_style()
            } else {
                state.theme.severity_style(f.severity)
            };
            Some(
                Row::new(vec![
                    format!("{prefix}{}", Theme::severity_badge(f.severity)),
                    f.dwarf_id.labelled_name(),
                    f.rule_id.clone(),
                    f.title.clone(),
                ])
                .style(style),
            )
        })
        .collect();

    let title = format!(
        " FINDINGS ({}/{} | Sort: {} | Sev: {} | Who: {}) ",
        total_visible,
        state.findings.len(),
        state.finding_sort.label(),
        state.finding_filter.severity_label(),
        state.finding_filter.dwarf_label(),
    );

    Table::new(
        rows,
        [
            Constraint::Length(9),
            Constraint::Length(18),
            Constraint::Length(24),
            Constraint::Min(18),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(state.theme.border_style(true)),
    )
}

/// Detail of the selected finding with its evidence references and remediation.
fn finding_detail_lines(state: &AppState) -> Vec<Line<'_>> {
    if let Some(finding) = state.selected_finding() {
        let mut lines = vec![
            Line::from(vec![
                Span::styled(
                    format!(" {} ", Theme::severity_badge(finding.severity)),
                    state.theme.severity_style(finding.severity),
                ),
                Span::styled(
                    format!(
                        " {} | Confidence: {:?} | Evidence: {:?}",
                        finding.rule_id, finding.confidence, finding.evidence_level
                    ),
                    state.theme.title_style(),
                ),
            ]),
            Line::from(format!(" Specialist: {}", finding.dwarf_id.labelled_name())),
            Line::from(format!(" Target:     {}", finding.target_url)),
            Line::from(format!(" Title:      {}", finding.title)),
            Line::from(""),
            Line::from(Span::styled(
                " Diagnostic Observation:",
                state.theme.title_style(),
            )),
            Line::from(format!(" {}", finding.description)),
            Line::from(""),
            Line::from(Span::styled(
                " Supporting Evidence (Press Enter to open in Evidence Explorer):",
                state.theme.title_style(),
            )),
        ];
        for (i, ev) in finding.evidence_refs.iter().enumerate() {
            lines.push(Line::from(format!(
                "  [{}] {:?}: {}",
                i + 1,
                ev.source,
                sanitize_line(&ev.detail, 90)
            )));
            if let Some(ref excerpt) = ev.excerpt {
                push_cargo_diagnostic_lines(&mut lines, excerpt, state.theme, "     ");
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            " Recommended Remediation:",
            state.theme.title_style(),
        )));
        lines.push(Line::from(format!(" {}", finding.recommendation)));
        lines
    } else {
        vec![Line::from(Span::styled(
            " No finding selected.",
            state.theme.muted_style(),
        ))]
    }
}

pub(super) fn render_findings(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let cols = if area.width >= 100 {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area)
    };

    frame.render_widget(findings_table(state, cols[0].height), cols[0]);

    let detail_block = Block::default()
        .title(" FINDING DETAILS ([ / ] scroll) ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(finding_detail_lines(state))
            .block(detail_block)
            .scroll((state.finding_detail_scroll, 0))
            .wrap(Wrap { trim: false }),
        cols[1],
    );
}
