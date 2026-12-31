//! Investigation and topology views.

use crate::investigation::HypothesisStatus;
use crate::tui::sanitize::sanitize_line;
use crate::tui::state::AppState;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table, Wrap};

use super::window_start;

/// Windowed table of hypotheses with the selection marked.
fn hypothesis_table(state: &AppState, height: u16) -> Table<'_> {
    let header =
        Row::new(vec!["ID", "Status", "Originating Rule", "Tool"]).style(state.theme.title_style());
    let window_size = usize::from(height.saturating_sub(4)).max(1);
    let start = window_start(state.selected_hypothesis_index, window_size);
    let rows: Vec<Row<'_>> = state
        .hypotheses
        .iter()
        .enumerate()
        .skip(start)
        .take(window_size)
        .map(|(idx, h)| {
            let is_selected = idx == state.selected_hypothesis_index;
            let prefix = if is_selected {
                state.theme.glyphs.selection_indicator()
            } else {
                "  "
            };
            let status_label = match h.status {
                HypothesisStatus::Proposed => "PROPOSED",
                HypothesisStatus::Supported => "SUPPORTED",
                HypothesisStatus::Rejected => "REJECTED",
                HypothesisStatus::Inconclusive => "INCONCLUSIVE",
            };
            let style = if is_selected {
                state.theme.selected_style()
            } else {
                state.theme.primary_style()
            };
            Row::new(vec![
                format!("{prefix}{}", h.id),
                status_label.to_owned(),
                h.originating_rule.clone(),
                h.requested_tool.clone(),
            ])
            .style(style)
        })
        .collect();

    Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(14),
            Constraint::Length(26),
            Constraint::Min(16),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title(format!(
                " KOMMANDANTZWERG HYPOTHESES ({}) ",
                state.hypotheses.len()
            ))
            .borders(Borders::ALL)
            .border_style(state.theme.border_style(true)),
    )
}

/// Detail of the selected hypothesis. The explanation is labelled as inferred, never as fact.
fn hypothesis_detail_lines(state: &AppState) -> Vec<Line<'_>> {
    if let Some(h) = state.hypotheses.get(state.selected_hypothesis_index) {
        let mut lines = vec![
            Line::from(format!(" Hypothesis: {} [{:?}]", h.id, h.status)),
            Line::from(format!(
                " Originating rule: {} (verified: {})",
                h.originating_rule, h.originating_rule_verified
            )),
            Line::from(format!(" Requested tool:   {}", h.requested_tool)),
            Line::from(""),
            Line::from(Span::styled(
                " Proposed Explanation (Inferred Hypothesis — Not Established Fact):",
                state.theme.title_style(),
            )),
            Line::from(format!(" {}", h.proposed_explanation)),
        ];
        if let Some(ref eval) = h.evaluation_summary {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                " Evidence-Backed Evaluation Summary:",
                state.theme.title_style(),
            )));
            lines.push(Line::from(format!(" {eval}")));
        }
        if !h.supporting_evidence.is_empty() {
            lines.push(Line::from(format!(
                " Supporting evidence: {}",
                h.supporting_evidence.join(", ")
            )));
        }
        if !h.missing_evidence.is_empty() {
            lines.push(Line::from(format!(
                " Missing evidence:    {}",
                h.missing_evidence.join(", ")
            )));
        }
        lines
    } else {
        vec![Line::from(Span::styled(
            " No agentic hypotheses recorded. Select Agentic Investigation mode in Launcher to run KommandantZwerg.",
            state.theme.muted_style(),
        ))]
    }
}

/// The four most recent tool invocations and the investigation conclusion.
fn tool_trace_lines(state: &AppState) -> Vec<Line<'_>> {
    let mut tool_lines: Vec<Line<'_>> = state
        .tool_trace
        .iter()
        .rev()
        .take(4)
        .rev()
        .map(|t| {
            Line::from(vec![
                Span::styled(format!(" {:<30} ", t.tool_id), state.theme.primary_style()),
                Span::styled(
                    format!("{:<10} ", t.status.label()),
                    state.theme.status_style(t.status),
                ),
                Span::styled(&t.summary, state.theme.muted_style()),
            ])
        })
        .collect();
    if let Some(ref conclusion) = state.investigation_conclusion {
        tool_lines.push(Line::from(format!(" Conclusion: {conclusion}")));
    }
    if tool_lines.is_empty() {
        tool_lines.push(Line::from(Span::styled(
            " No tool invocations recorded.",
            state.theme.muted_style(),
        )));
    }
    tool_lines
}

pub(super) fn render_investigation(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(7)])
        .split(area);

    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(vertical[0]);

    frame.render_widget(hypothesis_table(state, top_cols[0].height), top_cols[0]);

    let detail_block = Block::default()
        .title(" SELECTED HYPOTHESIS & EVIDENCE EVALUATION ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(hypothesis_detail_lines(state))
            .block(detail_block)
            .wrap(Wrap { trim: false }),
        top_cols[1],
    );

    let pending = state.approvals.pending.len();
    let intents = state.approvals.intents.len();
    let tool_block = Block::default()
        .title(format!(
            " TOOL TRACE & CONCLUSION  [A: Approvals ({pending} pending) / Intents ({intents})] "
        ))
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(tool_trace_lines(state)).block(tool_block),
        vertical[1],
    );
}

pub(super) fn render_topology(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let (table_area, risk_area) = if state.topology_risk.is_some() && area.height >= 16 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(9)])
            .split(area);
        (chunks[0], Some(chunks[1]))
    } else {
        (area, None)
    };

    let header = Row::new(vec![
        "Relation",
        "Target / Resource Node",
        "Provenance",
        "Detail",
    ])
    .style(state.theme.title_style());

    let window_size = usize::from(table_area.height.saturating_sub(4)).max(1);
    let window_start = if state.selected_topology_index >= window_size {
        state.selected_topology_index + 1 - window_size
    } else {
        0
    };

    let rows: Vec<Row<'_>> = state
        .topology_rows
        .iter()
        .enumerate()
        .skip(window_start)
        .take(window_size)
        .map(|(idx, node)| {
            let is_selected = idx == state.selected_topology_index;
            let prefix = if is_selected {
                state.theme.glyphs.selection_indicator()
            } else {
                "  "
            };
            let indent = "  ".repeat(node.depth);
            let branch = if node.depth == 0 {
                ""
            } else {
                state.theme.glyphs.tree_branch()
            };
            let provenance = if node.directly_observed {
                "Observed"
            } else {
                "Inferred"
            };
            let style = if is_selected {
                state.theme.selected_style()
            } else {
                state.theme.primary_style()
            };
            Row::new(vec![
                format!("{prefix}{}", node.relation_kind),
                format!("{indent}{branch}{}", node.label),
                provenance.to_owned(),
                node.detail.clone(),
            ])
            .style(style)
        })
        .collect();

    let title = format!(
        " APPLICATION & DEPENDENCY TOPOLOGY ({} node(s)) ",
        state.topology_rows.len()
    );
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(true));

    if state.topology_rows.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                " No topology nodes observed yet. Start an audit or crawl from Launcher (n).",
                state.theme.muted_style(),
            )))
            .block(block),
            table_area,
        );
        return;
    }

    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Min(36),
            Constraint::Length(12),
            Constraint::Length(28),
        ],
    )
    .header(header)
    .block(block);
    frame.render_widget(table, table_area);

    if let (Some(risk), Some(panel_area)) = (&state.topology_risk, risk_area) {
        render_topology_risk_panel(frame, panel_area, state, risk);
    }
}

fn render_topology_risk_panel(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    risk: &nzw_contracts::workbench::TopologyRiskSummaryView,
) {
    let mut lines = vec![Line::from(format!(
        " AssetGraph: {} nodes | {} edges | {} auth_boundary node(s)",
        risk.total_nodes, risk.total_edges, risk.auth_boundaries
    ))];
    if risk.top_gaps.is_empty() {
        lines.push(Line::from(" Coverage gaps: none reported."));
    } else {
        for gap in risk.top_gaps.iter().take(3) {
            lines.push(Line::from(format!(
                "  GAP p={:<3} [{}] {} ({})",
                gap.priority_score,
                gap.kind,
                sanitize_line(&gap.canonical_key, 72),
                gap.reason
            )));
        }
    }
    if !risk.top_blast_radius.is_empty() {
        for br in risk.top_blast_radius.iter().take(3) {
            lines.push(Line::from(format!(
                "  BLAST {:>2} nodes ({} ep) -> {}",
                br.affected_nodes,
                br.affected_endpoints,
                sanitize_line(&br.root_key, 72)
            )));
        }
    }
    let block = Block::default()
        .title(" ASSET GRAPH RISK: AUTH BOUNDARIES, COVERAGE GAPS & BLAST RADIUS ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(Paragraph::new(lines).block(block), area);
}
