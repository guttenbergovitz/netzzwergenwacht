//! Overview view.

use crate::domain::Severity;
use crate::tui::sanitize::sanitize_line;
use crate::tui::state::AppState;
use crate::tui::theme::Theme;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};

#[allow(clippy::too_many_lines)]
pub(super) fn render_overview(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(9),
            Constraint::Min(7),
            Constraint::Length(7),
        ])
        .split(area);

    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(vertical[0]);

    // 1. Application Surface panel (honest measured counters, no fabricated % bars).
    let discovered = state.target_rows.len();
    let inspected = state
        .target_rows
        .iter()
        .filter(|r| {
            matches!(
                r.state,
                crate::tui::state::TargetInspectionState::Completed
                    | crate::tui::state::TargetInspectionState::Partial
            )
        })
        .count();
    let queued = state
        .target_rows
        .iter()
        .filter(|r| matches!(r.state, crate::tui::state::TargetInspectionState::Queued))
        .count();
    let failed = state
        .target_rows
        .iter()
        .filter(|r| matches!(r.state, crate::tui::state::TargetInspectionState::Failed))
        .count();
    let skipped = state
        .target_rows
        .iter()
        .filter(|r| {
            matches!(
                r.state,
                crate::tui::state::TargetInspectionState::SkippedBudget
            )
        })
        .count();

    let passed_checks: usize = state.brigade_rows.iter().map(|b| b.checks_passed).sum();
    let failed_checks: usize = state.brigade_rows.iter().map(|b| b.checks_failed).sum();
    let evaluated_checks = passed_checks + failed_checks;
    let total_checks: usize = state.brigade_rows.iter().map(|b| b.checks_total).sum();
    let unverified_checks: usize = state
        .brigade_rows
        .iter()
        .map(|b| b.checks_skipped + b.checks_inconclusive)
        .sum();
    let pass_rate_line = if let Some(pct) = (passed_checks * 100).checked_div(evaluated_checks) {
        format!(
            " Verified Pass-Rate: {pct}% ({passed_checks}/{evaluated_checks} passed, {unverified_checks} unverified)"
        )
    } else {
        format!(" Checks: {total_checks} evaluated ({unverified_checks} unverified/skipped)")
    };

    let overview_assessment = state
        .audit_report
        .as_ref()
        .map(crate::analysis::assessment::assess_audit_report)
        .or_else(|| {
            state
                .crawl_summary
                .as_ref()
                .map(crate::analysis::assessment::assess_crawl_summary)
        });

    let (verdict_badge, verdict_detail) = state.quality_verdict_summary();
    let verdict_style = match verdict_badge {
        "FAIL" => state.theme.severity_style(Severity::Critical),
        "INSUFF" => state.theme.severity_style(Severity::Medium),
        "PASS" => state
            .theme
            .status_style(crate::tui::theme::OperationalStatus::Done),
        _ => state.theme.muted_style(),
    };

    let mut surface_lines = vec![
        Line::from(vec![
            Span::raw(" Verdict: "),
            Span::styled(format!(" {verdict_badge} "), verdict_style),
            Span::raw(format!(" {}", sanitize_line(&verdict_detail, 44))),
        ]),
        Line::from(format!(
            " Pages: {inspected}/{discovered} inspected | Queued: {queued} | Failed: {failed} | Deferred: {skipped}"
        )),
        Line::from(pass_rate_line),
    ];
    if let Some(ref assessment) = overview_assessment {
        let dom_pass = assessment
            .domains
            .iter()
            .filter(|d| d.verdict == crate::analysis::assessment::DomainVerdict::Pass)
            .count();
        let dom_fail = assessment
            .domains
            .iter()
            .filter(|d| d.verdict == crate::analysis::assessment::DomainVerdict::Fail)
            .count();
        let dom_insuff = assessment
            .domains
            .iter()
            .filter(|d| {
                d.verdict == crate::analysis::assessment::DomainVerdict::InsufficientEvidence
            })
            .count();
        let lh_suffix = state
            .lighthouse_performance_score()
            .map_or_else(String::new, |s| format!(" | Lighthouse Perf: {s}/100"));
        surface_lines.push(Line::from(format!(
            " Domains: PASS {dom_pass}/{} | FAIL {dom_fail} | INSUFF {dom_insuff}{lh_suffix}",
            assessment.domains.len()
        )));
    }
    if let Some(ref crawl) = state.crawl_summary {
        let payload = crate::report_html::summarise_resources(&crawl.resources);
        let payload_text = if payload.measured_count > 0 {
            format!(
                " | Payload: {} (JS {})",
                crate::report_html::format_bytes(payload.total_bytes),
                crate::report_html::format_bytes(payload.script_bytes)
            )
        } else {
            String::new()
        };
        surface_lines.push(Line::from(format!(
            " Systemic clusters: {}{payload_text}",
            crawl.systemic_issues.len()
        )));
    } else {
        surface_lines.push(Line::from(format!(
            " Scope: {}",
            if discovered > 1 {
                "Sampled multi-page surface"
            } else {
                "Single-target inspection"
            }
        )));
    }
    let surface_block = Block::default()
        .title(" EXECUTIVE SUMMARY & SURFACE ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(surface_lines).block(surface_block),
        top_cols[0],
    );

    // 2. Findings by severity panel.
    let crit = count_severity(state, Severity::Critical);
    let high = count_severity(state, Severity::High);
    let med = count_severity(state, Severity::Medium);
    let low = count_severity(state, Severity::Low);
    let info = count_severity(state, Severity::Info);

    let findings_lines = vec![
        Line::from(vec![
            Span::styled(
                format!(" {} ", Theme::severity_badge(Severity::Critical)),
                state.theme.severity_style(Severity::Critical),
            ),
            Span::raw(format!("Critical:      {crit}")),
        ]),
        Line::from(vec![
            Span::styled(
                format!(" {} ", Theme::severity_badge(Severity::High)),
                state.theme.severity_style(Severity::High),
            ),
            Span::raw(format!("High:          {high}")),
        ]),
        Line::from(vec![
            Span::styled(
                format!(" {} ", Theme::severity_badge(Severity::Medium)),
                state.theme.severity_style(Severity::Medium),
            ),
            Span::raw(format!("Medium:        {med}")),
        ]),
        Line::from(vec![
            Span::styled(
                format!(" {} ", Theme::severity_badge(Severity::Low)),
                state.theme.severity_style(Severity::Low),
            ),
            Span::raw(format!("Low:           {low}")),
        ]),
        Line::from(vec![
            Span::styled(
                format!(" {} ", Theme::severity_badge(Severity::Info)),
                state.theme.severity_style(Severity::Info),
            ),
            Span::raw(format!("Informational: {info}")),
        ]),
        Line::from(if crit + high > 0 {
            format!(" Release Gate: BLOCKED ({crit} Critical, {high} High)")
        } else {
            " Release Gate: CLEAR within observed scope".to_owned()
        }),
    ];
    let findings_block = Block::default()
        .title(" KEY STATS & SEVERITY ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(findings_lines).block(findings_block),
        top_cols[1],
    );

    // 3. Middle row: Active Brigade + Collectors & Investigation.
    let mid_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(vertical[1]);

    let brigade_items: Vec<ListItem<'_>> = state
        .brigade_rows
        .iter()
        .enumerate()
        .map(|(idx, b)| {
            let is_selected = idx == state.selected_brigade_index;
            let prefix = if is_selected {
                state.theme.glyphs.selection_indicator()
            } else {
                "  "
            };
            let name_style = if is_selected {
                state.theme.selected_style()
            } else {
                state.theme.primary_style()
            };
            let line = Line::from(vec![
                Span::styled(format!("{prefix}{:<21} ", b.display_name), name_style),
                Span::styled(
                    format!("{:<19} ", b.dwarf_id.english_domain()),
                    state.theme.muted_style(),
                ),
                Span::styled(
                    format!("{:<8} ", b.status.label()),
                    state.theme.status_style(b.status),
                ),
                Span::styled(
                    format!(
                        "{:>2}/{:<2} chk {:>2} iss",
                        b.checks_passed + b.checks_failed,
                        b.checks_total,
                        b.findings_count
                    ),
                    state.theme.muted_style(),
                ),
            ]);
            ListItem::new(line)
        })
        .collect();
    let brigade_list = List::new(brigade_items).block(
        Block::default()
            .title(" DIE ZWERGENBRIGADE (Up/Down select, Enter Brief) ")
            .borders(Borders::ALL)
            .border_style(state.theme.border_style(true)),
    );
    frame.render_widget(brigade_list, mid_cols[0]);

    let mut right_lines = Vec::new();
    let mut top_blockers: Vec<&crate::tui::state::FindingRow> = state
        .findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Critical | Severity::High))
        .collect();
    top_blockers.sort_by_key(|f| match f.severity {
        Severity::Critical => 0_u8,
        Severity::High => 1_u8,
        _ => 2_u8,
    });
    if !top_blockers.is_empty() {
        right_lines.push(Line::from(Span::styled(
            " Top Blockers (Meeting Agenda):",
            state.theme.title_style(),
        )));
        for blocker in top_blockers.into_iter().take(4) {
            right_lines.push(Line::from(vec![
                Span::styled(
                    format!(" {} ", Theme::severity_badge(blocker.severity)),
                    state.theme.severity_style(blocker.severity),
                ),
                Span::raw(sanitize_line(&blocker.title, 44)),
            ]));
        }
        right_lines.push(Line::from(""));
    }
    for (collector, status, detail) in &state.system_metrics.collector_statuses {
        right_lines.push(Line::from(vec![
            Span::styled(
                format!(" {:<18} ", collector.label()),
                state.theme.primary_style(),
            ),
            Span::styled(
                format!("{:<9} ", status.label()),
                state.theme.status_style(*status),
            ),
            Span::styled(sanitize_line(detail, 28), state.theme.muted_style()),
        ]));
    }
    let overview_assessment = state
        .audit_report
        .as_ref()
        .map(crate::analysis::assessment::assess_audit_report)
        .or_else(|| {
            state
                .crawl_summary
                .as_ref()
                .map(crate::analysis::assessment::assess_crawl_summary)
        });
    if let Some(assessment) = overview_assessment {
        right_lines.push(Line::from(""));
        right_lines.push(Line::from(Span::styled(
            " Quality Domains:",
            state.theme.title_style(),
        )));
        for chunk in assessment.domains.chunks(2) {
            let mut spans = Vec::new();
            for dom in chunk {
                let badge = dom.verdict.badge();
                let style = match dom.verdict {
                    crate::analysis::assessment::DomainVerdict::Fail => {
                        state.theme.severity_style(Severity::Critical)
                    }
                    crate::analysis::assessment::DomainVerdict::InsufficientEvidence => {
                        state.theme.severity_style(Severity::Medium)
                    }
                    crate::analysis::assessment::DomainVerdict::Pass => state
                        .theme
                        .status_style(crate::tui::theme::OperationalStatus::Done),
                    crate::analysis::assessment::DomainVerdict::NotApplicable
                    | crate::analysis::assessment::DomainVerdict::Waived => {
                        state.theme.muted_style()
                    }
                };
                spans.push(Span::raw(format!(
                    " {:<18} ",
                    sanitize_line(dom.domain.label(), 18)
                )));
                spans.push(Span::styled(format!("{badge:<6} "), style));
            }
            right_lines.push(Line::from(spans));
        }
    }
    let eaa_signals = state.eaa_wcag_signals();
    right_lines.push(Line::from(""));
    right_lines.push(Line::from(Span::styled(
        " EAA / WCAG 2.1 AA (Automated Signals — Not Legal Proof):",
        state.theme.title_style(),
    )));
    for chunk in eaa_signals.chunks(2) {
        let mut spans = Vec::new();
        for sig in chunk {
            let (badge, style) = match sig.status {
                crate::tui::state::EaaSignalStatus::AutomatedFailure(n) => (
                    format!("FAIL({n})"),
                    state.theme.severity_style(Severity::High),
                ),
                crate::tui::state::EaaSignalStatus::NoAutomatedFailures => (
                    "NO-FAIL".to_owned(),
                    state
                        .theme
                        .status_style(crate::tui::theme::OperationalStatus::Done),
                ),
                crate::tui::state::EaaSignalStatus::ManualOrUnverified => {
                    ("MANUAL".to_owned(), state.theme.muted_style())
                }
            };
            spans.push(Span::raw(format!(" {} {:<13} ", sig.criterion, sig.title)));
            spans.push(Span::styled(format!("{badge:<8} "), style));
        }
        right_lines.push(Line::from(spans));
    }
    if !state.hypotheses.is_empty() {
        right_lines.push(Line::from(""));
        right_lines.push(Line::from(Span::styled(
            format!(" Active Hypotheses: {}", state.hypotheses.len()),
            state.theme.title_style(),
        )));
        for h in state.hypotheses.iter().take(2) {
            right_lines.push(Line::from(format!(
                "  {} [{:?}] {}",
                h.id, h.status, h.originating_rule
            )));
        }
    }
    let collectors_block = Block::default()
        .title(" COLLECTORS & INVESTIGATION ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(right_lines).block(collectors_block),
        mid_cols[1],
    );

    // 4. Bottom row: Rolling recent activity log.
    let activity_lines: Vec<Line<'_>> = if state.recent_activity.is_empty() {
        vec![Line::from(Span::styled(
            " No diagnostic events recorded yet. Press n to open Launcher.",
            state.theme.muted_style(),
        ))]
    } else {
        state
            .recent_activity
            .iter()
            .rev()
            .take(5)
            .rev()
            .map(|entry| Line::from(format!(" {entry}")))
            .collect()
    };
    let activity_block = Block::default()
        .title(" RECENT ACTIVITY ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(activity_lines).block(activity_block),
        vertical[2],
    );
}

pub(super) fn count_severity(state: &AppState, severity: Severity) -> usize {
    state
        .findings
        .iter()
        .filter(|f| f.severity == severity)
        .count()
}

/// Builds the reconnaissance coverage block shown under the selected page, if a crawl ran.
pub(super) fn reconnaissance_coverage_lines(state: &AppState) -> Vec<Line<'static>> {
    let Some(crawl) = &state.crawl_summary else {
        return Vec::new();
    };
    let coverage = crawl.coverage;
    vec![
        Line::from(""),
        Line::from(Span::styled(
            " RECONNAISSANCE COVERAGE ",
            state.theme.title_style(),
        )),
        Line::from(format!(
            " Discovered {}  Fetched {}  Analysed {}",
            coverage.discovered_urls, coverage.fetched_urls, coverage.analysed_urls
        )),
        Line::from(format!(
            " Failed {}  Skipped {}  Cancelled {}  Robots blocked {}",
            coverage.failed_urls,
            coverage.skipped_budget_urls,
            coverage.cancelled_urls,
            coverage.robots_blocked_urls
        )),
        Line::from(format!(
            " Complete: {}  Budget exhausted: {}  Robots file: {}",
            if coverage.complete { "yes" } else { "no" },
            if crawl.budget_exhausted { "yes" } else { "no" },
            coverage.robots.label()
        )),
        Line::from(format!(
            " Resources acquired {} of {} discovered ({} cross-origin refusals, {} truncated)",
            coverage.resources.fetched_resources,
            coverage.resources.discovered_resources,
            coverage.resources.external_refused,
            coverage.resources.truncated_resources
        )),
        Line::from(format!(
            " Systemic clusters: {}  Dwarf check total: {}",
            crawl.systemic_issues.len(),
            crawl
                .analysis_totals
                .iter()
                .map(|total| total.checks_evaluated)
                .sum::<usize>()
        )),
    ]
}
