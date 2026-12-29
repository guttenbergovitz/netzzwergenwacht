//! Interactive modal for Level 3 approvals, intent steering and decision audit log (ADR 0056).

use crate::tui::sanitize::sanitize_line;
use crate::tui::state::AppState;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use super::chrome::centred_rect;

fn approval_detail_lines(state: &AppState) -> Vec<Line<'static>> {
    let q = &state.approvals;
    let Some(req) = q.pending.get(q.selected_approval_index) else {
        return vec![Line::from(Span::styled(
            " No pending Level 3 approval requests.",
            state.theme.muted_style(),
        ))];
    };
    let origin = sanitize_line(&req.spec.origin, 120);
    let method = sanitize_line(&req.spec.method, 16);
    let prefixes = req
        .spec
        .path_prefixes
        .iter()
        .map(|p| sanitize_line(p, 80))
        .collect::<Vec<_>>()
        .join(", ");
    let hash = sanitize_line(&req.spec_sha256, 64);
    let action = format!("{:?}", req.spec.action_type);
    let principal = sanitize_line(&q.operator_principal, 64);
    let mut lines = vec![
        Line::from(format!(
            " Request {} / Intent {} ({action})",
            sanitize_line(&req.approval_id, 48),
            sanitize_line(&req.intent_id, 48)
        )),
        Line::from(format!(" Method:   {method}")),
        Line::from(format!(
            " Origin:   {origin}  (origin_changed: {})",
            req.scope_diff.origin_changed
        )),
        Line::from(format!(" Prefixes: {prefixes}")),
        Line::from(format!(
            " Budget:   <= {} req / {} s",
            req.spec.estimated_requests, req.spec.max_duration_secs
        )),
        Line::from(format!(" SHA-256:  {hash}")),
        Line::from(format!(" Operator: {principal}")),
    ];
    if let Some(diff) = &req.spec.probe_file_diff {
        lines.push(Line::from(format!(
            " Diff:     {}",
            sanitize_line(diff, 160)
        )));
    }
    if let Some(note) = &req.context_note {
        lines.push(Line::from(Span::styled(
            format!(
                " Context note (untrusted, not hashed): {}",
                sanitize_line(note, 160)
            ),
            state.theme.muted_style(),
        )));
    }
    lines
}

fn intent_lines(state: &AppState) -> Vec<Line<'static>> {
    let q = &state.approvals;
    if q.intents.is_empty() {
        return vec![Line::from(Span::styled(
            " No acquisition intents recorded.",
            state.theme.muted_style(),
        ))];
    }
    q.intents
        .iter()
        .enumerate()
        .map(|(idx, row)| {
            let marker = if idx == q.selected_intent_index {
                state.theme.glyphs.selection_indicator()
            } else {
                "  "
            };
            let paused = if row.paused { " [PAUSED]" } else { "" };
            let style = if idx == q.selected_intent_index {
                state.theme.selected_style()
            } else {
                state.theme.primary_style()
            };
            Line::from(Span::styled(
                format!(
                    " {marker}{} [{:?}/{:?}] p={}{paused}  {}",
                    row.intent_id, row.rung, row.state, row.priority, row.reason
                ),
                style,
            ))
        })
        .collect()
}

fn decision_audit_lines(state: &AppState) -> Vec<Line<'static>> {
    let q = &state.approvals;
    if q.decisions.is_empty() {
        return vec![Line::from(Span::styled(
            " No operator decisions recorded yet.",
            state.theme.muted_style(),
        ))];
    }
    q.decisions
        .iter()
        .rev()
        .take(4)
        .map(|d| {
            let hash_short = sanitize_line(&d.approved_spec_sha256, 16);
            Line::from(format!(
                " {} [{:?}] by {} @ {} sha256={}…",
                sanitize_line(&d.decision_id, 24),
                d.outcome,
                sanitize_line(&d.actor_principal, 40),
                d.decided_at_unix_secs,
                hash_short
            ))
        })
        .collect()
}

pub(super) fn render_approvals_modal(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let modal = centred_rect(86, 82, area);
    frame.render_widget(Clear, modal);
    let block = Block::default()
        .title(format!(
            " LEVEL 3 APPROVALS ({} pending) & INTENT STEERING ",
            state.approvals.pending.len()
        ))
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(true));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(10),
            Constraint::Min(6),
            Constraint::Length(6),
            Constraint::Length(2),
        ])
        .split(inner);

    frame.render_widget(
        Paragraph::new(approval_detail_lines(state))
            .block(
                Block::default()
                    .title(" SELECTED APPROVAL SPEC ")
                    .borders(Borders::ALL)
                    .border_style(state.theme.border_style(false)),
            )
            .wrap(Wrap { trim: false }),
        chunks[0],
    );
    frame.render_widget(
        Paragraph::new(intent_lines(state))
            .block(
                Block::default()
                    .title(" ACQUISITION INTENTS (Left/Right select) ")
                    .borders(Borders::ALL)
                    .border_style(state.theme.border_style(false)),
            )
            .wrap(Wrap { trim: false }),
        chunks[1],
    );
    frame.render_widget(
        Paragraph::new(decision_audit_lines(state)).block(
            Block::default()
                .title(" DECISION AUDIT LOG ")
                .borders(Borders::ALL)
                .border_style(state.theme.border_style(false)),
        ),
        chunks[2],
    );

    let footer = if let Some(err) = &state.approvals.last_error {
        Line::from(Span::styled(
            format!(" Refused: {}", sanitize_line(err, 120)),
            state.theme.error_style(),
        ))
    } else {
        Line::from(Span::styled(
            " y:Approve  x:Reject  p:Pause/Resume  +/-:Priority  C:Cancel intent  j/k:Approval  Left/Right:Intent  Esc:Close",
            state.theme.muted_style(),
        ))
    };
    frame.render_widget(Paragraph::new(footer), chunks[3]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::escalation::{
        ApprovalActionType, ApprovalRequest, ApprovalSpec, ScopeDiff,
    };
    use crate::tui::action::UserAction;
    use crate::tui::keymap::translate_key_event;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn modal_strips_ansi_and_bidi_and_captures_approval_keys() {
        let spec = ApprovalSpec {
            action_type: ApprovalActionType::ActiveProbe,
            method: "GET".to_owned(),
            origin: "https://example.org".to_owned(),
            path_prefixes: vec!["/api/orders".to_owned()],
            probe_file_diff: Some("diff \x1b[31mRED\u{202E}bidi".to_owned()),
            estimated_requests: 4,
            max_duration_secs: 20,
        };
        let mut req = ApprovalRequest {
            approval_id: "apr-1".to_owned(),
            intent_id: "acq-1".to_owned(),
            hypothesis_id: None,
            spec,
            spec_sha256: String::new(),
            scope_diff: ScopeDiff {
                current_origin: "https://example.org".to_owned(),
                requested_origin: "https://example.org".to_owned(),
                origin_changed: false,
                requested_path_prefixes: vec!["/api/orders".to_owned()],
            },
            context_note: Some("note \x1b[32mGREEN\u{202E}".to_owned()),
            created_at_unix_secs: 1_700_000_000,
        };
        req.spec_sha256 = req.recomputed_spec_sha256();
        let expected_hash = req.spec_sha256.clone();

        let mut state = AppState::default();
        state.approvals.modal_open = true;
        state.approvals.pending.push(req);

        assert_eq!(
            translate_key_event(
                KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
                &state
            ),
            Some(UserAction::ApproveSelectedRequest)
        );
        assert_eq!(
            translate_key_event(
                KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
                &state
            ),
            Some(UserAction::RejectSelectedRequest)
        );
        assert_eq!(
            translate_key_event(
                KeyEvent::new(KeyCode::Char('C'), KeyModifiers::SHIFT),
                &state
            ),
            Some(UserAction::SteerIntentCancel)
        );

        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|f| render_approvals_modal(f, f.area(), &state))
            .unwrap();
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(rendered.contains(&expected_hash));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
    }
}
