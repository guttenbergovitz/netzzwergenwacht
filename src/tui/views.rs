//! Pure Ratatui rendering for all Zwergenleitstand views, modals, and status bars.
//!
//! Every rendering function is a pure projection of `&AppState` into a Ratatui
//! [`Frame`]. No network I/O, filesystem access, or subprocess execution takes
//! place during rendering.

mod approvals;
mod brigade;
mod chrome;
mod evidence;
mod findings;
mod history;
mod investigation;
mod modals;
mod overview;
mod runs;

use crate::tui::state::{AppState, WorkbenchView};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};

use self::approvals::render_approvals_modal;
use self::brigade::{render_brigade, render_targets};
use self::chrome::{
    render_footer, render_header, render_minimum_size_fallback, render_navigation_bar,
};
use self::evidence::render_evidence;
use self::findings::render_findings;
use self::history::{render_history, render_system};
use self::investigation::{render_investigation, render_topology};
use self::modals::{
    render_help_modal, render_launcher_modal, render_overview_brief_modal, render_review_modal,
};
use self::overview::render_overview;
use self::runs::render_runs;

/// Minimum supported terminal width in columns.
pub const MIN_TERMINAL_WIDTH: u16 = 80;

/// Minimum supported terminal height in rows.
pub const MIN_TERMINAL_HEIGHT: u16 = 24;

/// Top-level rendering entry point for Zwergenleitstand.
pub fn render(frame: &mut Frame<'_>, state: &AppState) {
    let area = frame.area();
    if area.width < MIN_TERMINAL_WIDTH || area.height < MIN_TERMINAL_HEIGHT {
        render_minimum_size_fallback(frame, area, state);
        return;
    }

    let root_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header bar
            Constraint::Length(2), // Navigation bar
            Constraint::Min(14),   // Active workbench view
            Constraint::Length(2), // Footer / search / keybinding bar
        ])
        .split(area);

    render_header(frame, root_chunks[0], state);
    render_navigation_bar(frame, root_chunks[1], state);

    match state.active_view {
        WorkbenchView::Overview => render_overview(frame, root_chunks[2], state),
        WorkbenchView::Brigade => render_brigade(frame, root_chunks[2], state),
        WorkbenchView::Targets => render_targets(frame, root_chunks[2], state),
        WorkbenchView::Findings => render_findings(frame, root_chunks[2], state),
        WorkbenchView::Evidence => render_evidence(frame, root_chunks[2], state),
        WorkbenchView::Investigation => render_investigation(frame, root_chunks[2], state),
        WorkbenchView::Topology => render_topology(frame, root_chunks[2], state),
        WorkbenchView::History => render_history(frame, root_chunks[2], state),
        WorkbenchView::System => render_system(frame, root_chunks[2], state),
        WorkbenchView::Runs => render_runs(frame, root_chunks[2], state),
    }

    render_footer(frame, root_chunks[3], state);

    if state.launcher.open {
        render_launcher_modal(frame, area, state);
    }
    if state.help_open {
        render_help_modal(frame, area, state);
    }
    if state.review_open {
        render_review_modal(frame, area, state);
    }
    if state.overview_brief_open {
        render_overview_brief_modal(frame, area, state);
    }
    if state.approvals.modal_open {
        render_approvals_modal(frame, area, state);
    }
}

/// First row index to render so `selected` stays inside a viewport of `viewport` rows.
///
/// The selection is kept at the bottom edge once it passes the viewport, which is how a
/// terminal operator expects a list to scroll: the cursor moves, the content follows.
fn window_start(selected: usize, viewport: usize) -> usize {
    selected.saturating_sub(viewport.max(1) - 1)
}

/// Truncates `text` from the front so the distinguishing tail survives.
///
/// A target list shows long URLs; clipping the right-hand end hides the part that
/// differs between pages, which is exactly the part the operator is looking for.
fn fit_tail(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count <= width {
        return text.to_owned();
    }
    if width <= 1 {
        return "…".chars().take(width).collect();
    }
    let mut out = String::from('…');
    out.extend(text.chars().skip(count - (width - 1)));
    out
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod navigation_tests;

#[cfg(test)]
mod runs_tests;
