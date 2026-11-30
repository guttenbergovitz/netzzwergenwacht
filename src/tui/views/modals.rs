//! Modal overlays: launcher, review, overview brief and help.

use crate::domain::Severity;
use crate::tui::sanitize::{sanitize_line, sanitize_url_for_display};
use crate::tui::state::{AppState, LauncherField};
use crate::tui::theme::Theme;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use super::chrome::centered_rect;
use super::evidence::lines::push_cargo_diagnostic_lines;

#[allow(clippy::too_many_lines)]
pub(super) fn render_launcher_modal(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let modal_area = centered_rect(78, 24, area);
    frame.render_widget(Clear, modal_area);

    let focus_marker = |field: LauncherField| -> &'static str {
        if state.launcher.focused_field == field {
            state.theme.glyphs.selection_indicator()
        } else {
            "  "
        }
    };
    let field_style = |field: LauncherField| {
        if state.launcher.focused_field == field {
            state.theme.selected_style()
        } else {
            state.theme.primary_style()
        }
    };

    let credential_display = state.launcher.credential_input.masked();
    let discovery_display = if let Some(error) = &state.launcher.discovery_error {
        format!("failed: {error}")
    } else if state.launcher.discovered_models.is_empty() {
        String::from("(not requested)")
    } else {
        format!("{} advertised", state.launcher.discovered_models.len())
    };
    let model_display = if state.launcher.model_input.is_empty() {
        "(from configuration, if any)".to_owned()
    } else {
        state.launcher.model_input.clone()
    };
    let mut lines = vec![
        Line::from(Span::styled(
            " Mission Control: target, mode, model route and Level 2 instruments:",
            state.theme.muted_style(),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                format!(" {}Target URL: ", focus_marker(LauncherField::TargetUrl)),
                field_style(LauncherField::TargetUrl),
            ),
            Span::styled(
                format!("[ {} ]", state.launcher.target_input),
                field_style(LauncherField::TargetUrl),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                format!(
                    " {}Mode (Space/Left/Right): ",
                    focus_marker(LauncherField::Mode)
                ),
                field_style(LauncherField::Mode),
            ),
            Span::styled(
                format!("( * ) {}", state.launcher.mode.label()),
                field_style(LauncherField::Mode),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                format!(
                    " {}Provider (Space/Left/Right): ",
                    focus_marker(LauncherField::Provider)
                ),
                field_style(LauncherField::Provider),
            ),
            Span::styled(
                state.launcher.provider.as_str().to_owned(),
                field_style(LauncherField::Provider),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!(" {}Model: ", focus_marker(LauncherField::Model)),
                field_style(LauncherField::Model),
            ),
            Span::styled(
                format!("[ {model_display} ]"),
                field_style(LauncherField::Model),
            ),
        ]),
        Line::from(vec![Span::styled(
            format!(
                " {}[ Discover models ]  {}",
                focus_marker(LauncherField::DiscoverModels),
                discovery_display
            ),
            field_style(LauncherField::DiscoverModels),
        )]),
        Line::from(vec![
            Span::styled(
                format!(
                    " {}Credential (session only): ",
                    focus_marker(LauncherField::Credential)
                ),
                field_style(LauncherField::Credential),
            ),
            Span::styled(credential_display, field_style(LauncherField::Credential)),
        ]),
        Line::from(vec![Span::styled(
            format!(
                " {}[ Test connection ]  status: {}",
                focus_marker(LauncherField::TestConnection),
                state.launcher.connection.label()
            ),
            field_style(LauncherField::TestConnection),
        )]),
        Line::from(""),
        Line::from(vec![Span::styled(
            format!(
                " {}Level 2 Chromium Browser:   [{}]  ({})",
                focus_marker(LauncherField::BrowserToggle),
                if state.launcher.enable_browser {
                    "x"
                } else {
                    " "
                },
                if state.instruments.chromium_available {
                    "Available"
                } else {
                    "Not detected"
                }
            ),
            field_style(LauncherField::BrowserToggle),
        )]),
        Line::from(vec![Span::styled(
            format!(
                " {}Level 2 axe-core A11y:      [{}]  ({})",
                focus_marker(LauncherField::AxeToggle),
                if state.launcher.enable_axe { "x" } else { " " },
                if state.instruments.axe_available {
                    "Available"
                } else {
                    "Not detected"
                }
            ),
            field_style(LauncherField::AxeToggle),
        )]),
        Line::from(vec![Span::styled(
            format!(
                " {}Level 2 Lighthouse Perf:    [{}]  ({})",
                focus_marker(LauncherField::LighthouseToggle),
                if state.launcher.enable_lighthouse {
                    "x"
                } else {
                    " "
                },
                if state.instruments.lighthouse_available {
                    "Available"
                } else {
                    "Not detected"
                }
            ),
            field_style(LauncherField::LighthouseToggle),
        )]),
        Line::from(""),
        Line::from(vec![Span::styled(
            format!(
                " {}[ START DIAGNOSTIC RUN (Enter) ]",
                focus_marker(LauncherField::StartButton)
            ),
            field_style(LauncherField::StartButton),
        )]),
    ];

    if let Some(ref err) = state.launcher.error_message {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(" Validation error: {err}"),
            state.theme.error_style(),
        )));
    } else {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            " Tab/Up/Down:Move   Enter:Activate   r:Review   Esc:Close   q:Quit",
            state.theme.muted_style(),
        )));
    }

    let block = Block::default()
        .title(" ZWERGENLEITSTAND LAUNCHER ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(true));
    frame.render_widget(Paragraph::new(lines).block(block), modal_area);
}

pub(super) fn render_review_modal(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let modal_area = centered_rect(84, 24, area);
    frame.render_widget(Clear, modal_area);

    let mut lines = vec![
        Line::from(Span::styled(
            " Mission Review: the exact configuration this run will use.",
            state.theme.title_style(),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                " Target        : {}",
                sanitize_url_for_display(&state.launcher.target_input, 96)
            ),
            state.theme.primary_style(),
        )),
        Line::from(Span::styled(
            format!(
                " Mode          : {}   instruments: browser={} axe={} lighthouse={}",
                state.launcher.mode.label(),
                state.launcher.enable_browser,
                state.launcher.enable_axe,
                state.launcher.enable_lighthouse
            ),
            state.theme.primary_style(),
        )),
        Line::from(Span::styled(
            format!(
                " Provider/model: {} / {}   connection: {}",
                state.launcher.provider.as_str(),
                if state.launcher.model_input.is_empty() {
                    "(from configuration)"
                } else {
                    state.launcher.model_input.as_str()
                },
                state.launcher.connection.label()
            ),
            state.theme.primary_style(),
        )),
        Line::from(Span::styled(
            " Credentials   : session only; never written to reports, history or logs.",
            state.theme.muted_style(),
        )),
        Line::from(""),
    ];

    if let Some(config) = state.config.as_ref() {
        let source = state
            .config_source
            .clone()
            .unwrap_or_else(|| "loaded configuration".to_owned());
        let effective = config.effective(&crate::config::ConfigSource::BuiltInDefaults);
        let mut effective = effective;
        effective.source = source;
        for line in effective.render_lines() {
            lines.push(Line::from(Span::styled(
                format!(" {line}"),
                state.theme.primary_style(),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            " No configuration file was loaded; built-in defaults and launcher values apply.",
            state.theme.warning_style(),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " r/Esc:Close review   Enter:Start mission   q:Quit",
        state.theme.muted_style(),
    )));

    let block = Block::default()
        .title(" MISSION REVIEW ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(true));
    frame.render_widget(Paragraph::new(lines).block(block), modal_area);
}

#[allow(clippy::too_many_lines)]
pub(super) fn render_overview_brief_modal(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let Some(row) = state.brigade_rows.get(state.selected_brigade_index) else {
        return;
    };
    let mut lines = vec![
        Line::from(vec![
            Span::styled(format!(" {} ", row.display_name), state.theme.title_style()),
            Span::styled(
                format!(
                    "— {} ({})",
                    row.dwarf_id.english_domain(),
                    row.status.label()
                ),
                state.theme.muted_style(),
            ),
        ]),
        Line::from(format!(" Role: {}", row.responsibility)),
        Line::from(format!(
            " Checks: {} evaluated | {} passed | {} failed | {} skipped | {} inconclusive | {} findings",
            row.checks_total,
            row.checks_passed,
            row.checks_failed,
            row.checks_skipped,
            row.checks_inconclusive,
            row.findings_count
        )),
        Line::from(""),
    ];

    if row.dwarf_id == crate::brigade::DwarfId::Zugaenglichkeits {
        lines.push(Line::from(Span::styled(
            " EAA / WCAG 2.1 AA / EN 301 549 (Automated Signals — Not Proof of Legal Compliance):",
            state.theme.title_style(),
        )));
        for sig in state.eaa_wcag_signals() {
            let (badge, style) = match sig.status {
                crate::tui::state::EaaSignalStatus::AutomatedFailure(n) => (
                    format!("FAIL ({n} automated finding(s))"),
                    state.theme.severity_style(Severity::High),
                ),
                crate::tui::state::EaaSignalStatus::NoAutomatedFailures => (
                    "NO AUTOMATED FAILURES (manual audit still required)".to_owned(),
                    state
                        .theme
                        .status_style(crate::tui::theme::OperationalStatus::Done),
                ),
                crate::tui::state::EaaSignalStatus::ManualOrUnverified => {
                    ("MANUAL / UNVERIFIED".to_owned(), state.theme.muted_style())
                }
            };
            lines.push(Line::from(vec![
                Span::raw(format!("   {:<9} {:<18} ", sig.criterion, sig.title)),
                Span::styled(badge, style),
            ]));
        }
        lines.push(Line::from(""));
    }

    let mut domain_findings: Vec<&crate::tui::state::FindingRow> = state
        .findings
        .iter()
        .filter(|f| f.dwarf_id == row.dwarf_id)
        .collect();
    domain_findings.sort_by_key(|f| match f.severity {
        Severity::Critical => 0_u8,
        Severity::High => 1_u8,
        Severity::Medium => 2_u8,
        Severity::Low => 3_u8,
        Severity::Info => 4_u8,
    });

    lines.push(Line::from(Span::styled(
        format!(" Major Findings ({} total):", domain_findings.len()),
        state.theme.title_style(),
    )));
    if domain_findings.is_empty() {
        lines.push(Line::from(Span::styled(
            "   No findings recorded for this specialist in the current run.",
            state.theme.muted_style(),
        )));
    } else {
        for f in domain_findings.iter().take(5) {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("   [{}] ", Theme::severity_badge(f.severity)),
                    state.theme.severity_style(f.severity),
                ),
                Span::styled(format!("{} — ", f.rule_id), state.theme.primary_style()),
                Span::raw(sanitize_line(&f.title, 64)),
            ]));
            if let Some(excerpt) = f.evidence_refs.iter().find_map(|ev| ev.excerpt.as_ref()) {
                push_cargo_diagnostic_lines(&mut lines, excerpt, state.theme, "     ");
            }
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " [Enter] Open Findings for specialist   [b] Open Brigade view   [Esc] Close brief",
        state.theme.title_style(),
    )));

    let modal_area = centered_rect(96, 26, area);
    frame.render_widget(Clear, modal_area);
    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .title(format!(
                        " EXECUTIVE DOMAIN BRIEF: {} ",
                        row.dwarf_id.english_domain().to_ascii_uppercase()
                    ))
                    .borders(Borders::ALL)
                    .border_style(state.theme.border_style(true)),
            )
            .wrap(Wrap { trim: false }),
        modal_area,
    );
}

pub(super) fn render_help_modal(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let modal_area = centered_rect(70, 22, area);
    frame.render_widget(Clear, modal_area);

    let lines = vec![
        Line::from(Span::styled(
            " Global Navigation & Workbench Controls",
            state.theme.title_style(),
        )),
        Line::from("  1 - 9          Jump directly to Overview..System views"),
        Line::from("  Tab / BackTab  Cycle next / previous view"),
        Line::from("  j / k or Up/Dn Move selection up or down"),
        Line::from("  h / l or Lf/Rt Switch Evidence family or view"),
        Line::from("  g / G          Jump to first / last row"),
        Line::from("  PageUp / PgDn  Paginate 16 items in Evidence or Findings"),
        Line::from("  Enter          Inspect selected item / Jump Finding -> Evidence"),
        Line::from("  /              Focus live search & filter bar in Findings"),
        Line::from("  s              Cycle Findings sort order"),
        Line::from("  v              Cycle Findings minimum severity filter"),
        Line::from("  d              Cycle Findings specialist (dwarf) filter"),
        Line::from("  [ / ]          Scroll Finding Details pane up / down"),
        Line::from("  n              Open Launcher to configure or start a new run"),
        Line::from("  r              Open Mission Review modal"),
        Line::from("  w              Save current AuditReport to JSON"),
        Line::from("  e              Export self-contained HTML report"),
        Line::from("  t / a          Cycle theme (Dark/Contrast/Mono) / Toggle ASCII"),
        Line::from("  c              Cancel active diagnostic run"),
        Line::from("  ? / Esc        Close this Help overlay"),
        Line::from("  q / Ctrl+C     Exit Zwergenleitstand (press q twice while running)"),
    ];
    let block = Block::default()
        .title(" ZWERGENLEITSTAND KEYBOARD REFERENCE ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(true));
    frame.render_widget(Paragraph::new(lines).block(block), modal_area);
}
