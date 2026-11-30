//! History and system views.

use crate::tui::sanitize::{sanitize_line, sanitize_url_for_display};
use crate::tui::state::{AppState, format_rendered_diff_summary};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table};

use super::{MIN_TERMINAL_HEIGHT, MIN_TERMINAL_WIDTH, window_start};

/// Windowed run-history table.
fn history_table(state: &AppState, height: u16) -> Table<'_> {
    let header = Row::new(vec![
        "Run #",
        "Timestamp (Unix)",
        "Target",
        "HTTP",
        "Findings",
        "Checks",
        "Rendered History",
    ])
    .style(state.theme.title_style());

    let window_size = usize::from(height.saturating_sub(4)).max(1);
    let start = window_start(state.selected_history_index, window_size);
    let rows: Vec<Row<'_>> = state
        .history_rows
        .iter()
        .enumerate()
        .skip(start)
        .take(window_size)
        .map(|(idx, r)| {
            let is_selected = idx == state.selected_history_index;
            let prefix = if is_selected {
                state.theme.glyphs.selection_indicator()
            } else {
                "  "
            };
            let style = if is_selected {
                state.theme.selected_style()
            } else {
                state.theme.primary_style()
            };
            Row::new(vec![
                format!("{prefix}#{}", r.index + 1),
                r.captured_at_unix_secs.to_string(),
                r.target.clone(),
                r.http_status.clone(),
                format!("{} ({} Crit/High)", r.findings_count, r.high_or_crit_count),
                r.checks_summary.clone(),
                if r.has_rendered_history {
                    String::from("Available")
                } else {
                    String::from("None")
                },
            ])
            .style(style)
        })
        .collect();

    Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(16),
            Constraint::Min(22),
            Constraint::Length(12),
            Constraint::Length(20),
            Constraint::Length(18),
            Constraint::Length(16),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title(" HISTORICAL RUNS (Press Enter to compare selected baseline against latest) ")
            .borders(Borders::ALL)
            .border_style(state.theme.border_style(true)),
    )
}

/// Baseline-versus-current comparison, with the comparability caveats stated.
fn regression_lines(state: &AppState) -> Vec<Line<'_>> {
    if let Some(ref reg) = state.regression {
        let mut lines = vec![
            Line::from(format!(
                " Baseline: {} (t={}) -> Current: {} (t={})",
                sanitize_url_for_display(&reg.baseline_target, 48),
                reg.baseline_captured_at_unix_secs,
                sanitize_url_for_display(&reg.current_target, 48),
                reg.current_captured_at_unix_secs
            )),
            Line::from(format!(
                " New: {} | Persisting: {} | Worsened: {} | Improved: {} | Resolved: {} | Reintroduced: {} | Unverified: {}",
                reg.summary.new_count,
                reg.summary.persisting_count,
                reg.summary.worsened_count,
                reg.summary.improved_count,
                reg.summary.resolved_count,
                reg.summary.reintroduced_count,
                reg.summary.unverified_count,
            )),
            Line::from(format!(
                " Rendered Text Fingerprint Diff: {}",
                format_rendered_diff_summary(reg.rendered_text.as_ref())
            )),
        ];
        if let Some(ref reason) = reg.not_comparable_reason {
            lines.push(Line::from(Span::styled(
                format!(" Comparability Warning: {}", sanitize_line(reason, 100)),
                state.theme.warning_style(),
            )));
        }
        lines.push(Line::from(Span::styled(
            " Note: Unverified checks reflect skipped/unavailable collectors, not resolved issues.",
            state.theme.muted_style(),
        )));
        lines
    } else {
        vec![Line::from(Span::styled(
            " No historical regression comparison loaded. Pass --history <file.jsonl> or --baseline <file.json>.",
            state.theme.muted_style(),
        ))]
    }
}

/// Run identity, counters and the agent budget ledger.
fn execution_lines(state: &AppState) -> Vec<Line<'_>> {
    let secs = state.system_metrics.elapsed_ms / 1000;
    vec![
        Line::from(format!(
            " Run ID:               {}",
            state
                .active_run_id
                .as_deref()
                .unwrap_or("None (Offline / Idle)")
        )),
        Line::from(format!(" Lifecycle State:      {:?}", state.lifecycle)),
        Line::from(format!(" Elapsed Time:         {secs} s")),
        Line::from(format!(
            " HTTP Requests:        {}",
            state.system_metrics.http_requests
        )),
        Line::from(format!(
            " Browser Sessions:     {}",
            state.system_metrics.browser_sessions
        )),
        Line::from(format!(
            " Structured Events:    {} received ({} progress coalesced, {} dropped, {} sequence gaps)",
            state.system_metrics.total_events_received,
            state.system_metrics.dropped_progress_events,
            state.system_metrics.dropped_events,
            state.system_metrics.sequence_gap_events
        )),
        Line::from(""),
        Line::from(Span::styled(
            " AGENT & BUDGET LEDGER",
            state.theme.title_style(),
        )),
        Line::from(format!(
            " LLM Turns Used:       {} / {}",
            state.system_metrics.llm_turns_used, state.system_metrics.max_llm_turns
        )),
        Line::from(format!(
            " Diagnostic Tool Calls:{} / {}",
            state.system_metrics.tool_calls_used, state.system_metrics.max_tool_calls
        )),
        Line::from(" Token Cost Estimate:  Unavailable (no pricing configured)"),
    ]
}

/// Detected instruments, terminal settings and collector outcomes.
fn instrument_lines(state: &AppState) -> Vec<Line<'_>> {
    let mut right_lines = vec![
        Line::from(Span::styled(
            " DETECTED RUNTIME INSTRUMENTS",
            state.theme.title_style(),
        )),
        Line::from(format!(
            " Chromium:       {} ({})",
            if state.instruments.chromium_available {
                "Available"
            } else {
                "Unavailable"
            },
            state.instruments.chromium_detail
        )),
        Line::from(format!(
            " axe-core:       {}",
            if state.instruments.axe_available {
                "Available"
            } else {
                "Unavailable"
            }
        )),
        Line::from(format!(
            " Lighthouse:     {}",
            if state.instruments.lighthouse_available {
                "Available"
            } else {
                "Unavailable"
            }
        )),
        Line::from(format!(" Agent Provider: {}", state.instruments.llm_detail)),
        Line::from(""),
        Line::from(Span::styled(
            " TERMINAL & DISPLAY SETTINGS",
            state.theme.title_style(),
        )),
        Line::from(format!(
            " Viewport:       {}x{} (min {}x{})",
            state.terminal_width, state.terminal_height, MIN_TERMINAL_WIDTH, MIN_TERMINAL_HEIGHT
        )),
        Line::from(format!(
            " Theme Mode:     {:?} (press t to cycle)",
            state.theme.mode
        )),
        Line::from(format!(
            " Glyph Set:      {:?} (press a to toggle)",
            state.theme.glyphs
        )),
    ];
    right_lines.push(Line::from(""));
    right_lines.push(Line::from(Span::styled(
        " COLLECTOR OUTCOMES",
        state.theme.title_style(),
    )));
    for (c, status, detail) in &state.system_metrics.collector_statuses {
        right_lines.push(Line::from(format!(
            "  {:<18} {:<10} {}",
            c.label(),
            status.label(),
            detail
        )));
    }
    right_lines
}

pub(super) fn render_history(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(9)])
        .split(area);

    frame.render_widget(history_table(state, chunks[0].height), chunks[0]);

    let reg_block = Block::default()
        .title(" HISTORICAL REGRESSION & COMPARABILITY ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(regression_lines(state)).block(reg_block),
        chunks[1],
    );
}

pub(super) fn render_system(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let left_block = Block::default()
        .title(" EXECUTION & BUDGET HEALTH ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(execution_lines(state)).block(left_block),
        cols[0],
    );

    let right_block = Block::default()
        .title(" INSTRUMENTS & ENVIRONMENT ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(instrument_lines(state)).block(right_block),
        cols[1],
    );
}
