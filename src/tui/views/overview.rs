//! Overview view.

use crate::domain::Severity;
use crate::tui::sanitize::sanitize_line;
use crate::tui::state::AppState;
use crate::tui::theme::Theme;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};

use crate::analysis::assessment::{DomainVerdict, QualityAssessment};
use crate::tui::state::{EaaSignalStatus, FindingRow, TargetInspectionState};
use crate::tui::theme::OperationalStatus;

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
    let mid_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(vertical[1]);

    let assessment = overview_assessment(state);
    frame.render_widget(
        Paragraph::new(surface_lines(state, assessment.as_ref()))
            .block(panel(state, " EXECUTIVE SUMMARY & SURFACE ")),
        top_cols[0],
    );
    frame.render_widget(
        Paragraph::new(severity_lines(state)).block(panel(state, " KEY STATS & SEVERITY ")),
        top_cols[1],
    );
    frame.render_widget(brigade_list(state), mid_cols[0]);
    frame.render_widget(
        Paragraph::new(collector_lines(state, assessment.as_ref()))
            .block(panel(state, " COLLECTORS & INVESTIGATION ")),
        mid_cols[1],
    );
    frame.render_widget(
        Paragraph::new(activity_lines(state)).block(panel(state, " RECENT ACTIVITY ")),
        vertical[2],
    );
}

/// A bordered, unfocused panel with the given title.
fn panel<'a>(state: &AppState, title: &'a str) -> Block<'a> {
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false))
}

/// The quality assessment of the audit report, or of the crawl summary when no audit ran.
fn overview_assessment(state: &AppState) -> Option<QualityAssessment> {
    state
        .audit_report
        .as_ref()
        .map(crate::analysis::assessment::assess_audit_report)
        .or_else(|| {
            state
                .crawl_summary
                .as_ref()
                .map(crate::analysis::assessment::assess_crawl_summary)
        })
}

fn count_targets(state: &AppState, wanted: &[TargetInspectionState]) -> usize {
    state
        .target_rows
        .iter()
        .filter(|r| wanted.contains(&r.state))
        .count()
}

/// Application surface panel: verdict, page counters, pass-rate and scope. Counters are
/// measured values, never fabricated percentage bars.
fn surface_lines<'a>(state: &'a AppState, assessment: Option<&QualityAssessment>) -> Vec<Line<'a>> {
    let discovered = state.target_rows.len();
    let inspected = count_targets(
        state,
        &[
            TargetInspectionState::Completed,
            TargetInspectionState::Partial,
        ],
    );
    let queued = count_targets(state, &[TargetInspectionState::Queued]);
    let failed = count_targets(state, &[TargetInspectionState::Failed]);
    let skipped = count_targets(state, &[TargetInspectionState::SkippedBudget]);

    let (verdict_badge, verdict_detail) = state.quality_verdict_summary();
    let verdict_style = match verdict_badge {
        "FAIL" | "ERROR" => state.theme.severity_style(Severity::Critical),
        "INSUFF" | "CANCEL" => state.theme.severity_style(Severity::Medium),
        "PASS" => state.theme.status_style(OperationalStatus::Done),
        _ => state.theme.muted_style(),
    };
    let mut lines = vec![
        Line::from(vec![
            Span::raw(" Verdict: "),
            Span::styled(format!(" {verdict_badge} "), verdict_style),
            Span::raw(format!(" {}", sanitize_line(&verdict_detail, 44))),
        ]),
        Line::from(format!(
            " Pages: {inspected}/{discovered} inspected | Queued: {queued} | Failed: {failed} | Deferred: {skipped}"
        )),
        Line::from(pass_rate_line(state)),
    ];
    if let Some(assessment) = assessment {
        lines.push(domain_summary_line(state, assessment));
    }
    lines.push(Line::from(match &state.crawl_summary {
        Some(crawl) => crawl_summary_text(crawl),
        None => format!(
            " Scope: {}",
            if discovered > 1 {
                "Sampled multi-page surface"
            } else {
                "Single-target inspection"
            }
        ),
    }));
    lines
}

/// Pass-rate over evaluated checks. Skipped and inconclusive checks are reported separately
/// and never counted as passes.
fn pass_rate_line(state: &AppState) -> String {
    let passed: usize = state.brigade_rows.iter().map(|b| b.checks_passed).sum();
    let failed: usize = state.brigade_rows.iter().map(|b| b.checks_failed).sum();
    let evaluated = passed + failed;
    let unverified: usize = state
        .brigade_rows
        .iter()
        .map(|b| b.checks_skipped + b.checks_inconclusive)
        .sum();
    if let Some(pct) = (passed * 100).checked_div(evaluated) {
        if unverified > 0 {
            format!(
                " Verified Pass-Rate: {pct}% of evaluated ({passed}/{evaluated}; {unverified} unverified)"
            )
        } else {
            format!(" Verified Pass-Rate: {pct}% ({passed}/{evaluated} passed)")
        }
    } else {
        format!(" Checks: 0 evaluated ({unverified} unverified/skipped)")
    }
}

/// One-line count of quality domains by verdict, plus the Lighthouse score when measured.
fn domain_summary_line(state: &AppState, assessment: &QualityAssessment) -> Line<'static> {
    let count = |verdict: DomainVerdict| {
        assessment
            .domains
            .iter()
            .filter(|d| d.verdict == verdict)
            .count()
    };
    let lighthouse = state
        .lighthouse_performance_score()
        .map_or_else(String::new, |s| format!(" | Lighthouse Perf: {s}/100"));
    Line::from(format!(
        " Domains: PASS {}/{} | FAIL {} | INSUFF {} | N/EVAL {} | ERROR {}{lighthouse}",
        count(DomainVerdict::Pass),
        assessment.domains.len(),
        count(DomainVerdict::Fail),
        count(DomainVerdict::InsufficientEvidence),
        count(DomainVerdict::NotEvaluated),
        count(DomainVerdict::ExecutionError),
    ))
}

/// Systemic cluster count and measured payload size of the crawl.
fn crawl_summary_text(crawl: &crate::discovery::CrawlSummary) -> String {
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
    format!(
        " Systemic clusters: {}{payload_text}",
        crawl.systemic_issues.len()
    )
}

/// Findings by severity plus the release-gate line.
fn severity_lines(state: &AppState) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = [
        (Severity::Critical, "Critical:"),
        (Severity::High, "High:"),
        (Severity::Medium, "Medium:"),
        (Severity::Low, "Low:"),
        (Severity::Info, "Informational:"),
    ]
    .into_iter()
    .map(|(severity, label)| {
        Line::from(vec![
            Span::styled(
                format!(" {} ", Theme::severity_badge(severity)),
                state.theme.severity_style(severity),
            ),
            Span::raw(format!("{label:<15}{}", count_severity(state, severity))),
        ])
    })
    .collect();
    let crit = count_severity(state, Severity::Critical);
    let high = count_severity(state, Severity::High);
    let (verdict_badge, _) = state.quality_verdict_summary();
    let gate_line = if crit + high > 0 || verdict_badge == "FAIL" {
        format!(" Release Gate: BLOCKED ({crit} Critical, {high} High)")
    } else if verdict_badge == "PASS" {
        " Release Gate: CLEAR within observed scope".to_owned()
    } else {
        format!(" Release Gate: NOT CLEAR ({verdict_badge})")
    };
    lines.push(Line::from(gate_line));
    lines
}

/// The selectable list of dwarves with their check progress.
fn brigade_list(state: &AppState) -> List<'_> {
    let items: Vec<ListItem<'_>> = state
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
            ListItem::new(Line::from(vec![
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
            ]))
        })
        .collect();
    List::new(items).block(
        Block::default()
            .title(" DIE ZWERGENBRIGADE (Up/Down select, Enter Brief) ")
            .borders(Borders::ALL)
            .border_style(state.theme.border_style(true)),
    )
}

/// Right-hand panel: blockers, collector status, quality domains, EAA signals, hypotheses.
fn collector_lines<'a>(
    state: &'a AppState,
    assessment: Option<&QualityAssessment>,
) -> Vec<Line<'a>> {
    let mut lines = blocker_lines(state);
    for (collector, status, detail) in &state.system_metrics.collector_statuses {
        lines.push(Line::from(vec![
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
    if let Some(assessment) = assessment {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            " Quality Domains:",
            state.theme.title_style(),
        )));
        for chunk in assessment.domains.chunks(2) {
            let mut spans = Vec::new();
            for dom in chunk {
                let style = match dom.verdict {
                    DomainVerdict::Fail => state.theme.severity_style(Severity::Critical),
                    DomainVerdict::InsufficientEvidence => {
                        state.theme.severity_style(Severity::Medium)
                    }
                    DomainVerdict::ExecutionError => state.theme.severity_style(Severity::High),
                    DomainVerdict::Pass => state.theme.status_style(OperationalStatus::Done),
                    DomainVerdict::NotEvaluated
                    | DomainVerdict::NotApplicable
                    | DomainVerdict::Waived => state.theme.muted_style(),
                };
                spans.push(Span::raw(format!(
                    " {:<18} ",
                    sanitize_line(dom.domain.label(), 18)
                )));
                spans.push(Span::styled(format!("{:<6} ", dom.verdict.badge()), style));
            }
            lines.push(Line::from(spans));
        }
    }
    lines.extend(eaa_lines(state));
    if !state.hypotheses.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(" Active Hypotheses: {}", state.hypotheses.len()),
            state.theme.title_style(),
        )));
        for h in state.hypotheses.iter().take(2) {
            lines.push(Line::from(format!(
                "  {} [{:?}] {}",
                h.id, h.status, h.originating_rule
            )));
        }
    }
    lines
}

/// The four most severe blockers for the meeting agenda, critical before high.
fn blocker_lines(state: &AppState) -> Vec<Line<'_>> {
    let mut blockers: Vec<&FindingRow> = state
        .findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Critical | Severity::High))
        .collect();
    blockers.sort_by_key(|f| u8::from(f.severity != Severity::Critical));
    if blockers.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![Line::from(Span::styled(
        " Top Blockers (Meeting Agenda):",
        state.theme.title_style(),
    ))];
    for blocker in blockers.into_iter().take(4) {
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {} ", Theme::severity_badge(blocker.severity)),
                state.theme.severity_style(blocker.severity),
            ),
            Span::raw(sanitize_line(&blocker.title, 44)),
        ]));
    }
    lines.push(Line::from(""));
    lines
}

/// Automated EAA/WCAG signals. These are signals, never legal proof of compliance.
fn eaa_lines(state: &AppState) -> Vec<Line<'_>> {
    let mut lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            " EAA / WCAG 2.1 AA (Automated Signals — Not Legal Proof):",
            state.theme.title_style(),
        )),
    ];
    for chunk in state.eaa_wcag_signals().chunks(2) {
        let mut spans = Vec::new();
        for sig in chunk {
            let (badge, style) = match sig.status {
                EaaSignalStatus::AutomatedFailure(n) => (
                    format!("FAIL({n})"),
                    state.theme.severity_style(Severity::High),
                ),
                EaaSignalStatus::NoAutomatedFailures => (
                    "NO-FAIL".to_owned(),
                    state.theme.status_style(OperationalStatus::Done),
                ),
                EaaSignalStatus::ManualOrUnverified => {
                    ("MANUAL".to_owned(), state.theme.muted_style())
                }
            };
            spans.push(Span::raw(format!(" {} {:<13} ", sig.criterion, sig.title)));
            spans.push(Span::styled(format!("{badge:<8} "), style));
        }
        lines.push(Line::from(spans));
    }
    lines
}

/// The five most recent activity entries, oldest first.
fn activity_lines(state: &AppState) -> Vec<Line<'_>> {
    if state.recent_activity.is_empty() {
        return vec![Line::from(Span::styled(
            " No diagnostic events recorded yet. Press n to open Launcher.",
            state.theme.muted_style(),
        ))];
    }
    state
        .recent_activity
        .iter()
        .rev()
        .take(5)
        .rev()
        .map(|entry| Line::from(format!(" {entry}")))
        .collect()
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
