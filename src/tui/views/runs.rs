//! Runs view (`0`): the audited sites, the runs of a site and the findings of a run, read from
//! the evidence store.

use nzw_contracts::sites::SiteView;
use nzw_contracts::time::format_utc;
use nzw_contracts::workbench::{FindingView, RunSummaryView};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};

use crate::tui::sanitize::sanitize_line;
use crate::tui::state::{AppState, Read, RunBrowse, RunsLevel};
use crate::tui::theme::Theme;

use super::window_start;

fn plural(count: usize) -> String {
    if count == 1 {
        "1 run".to_owned()
    } else {
        format!("{count} runs")
    }
}

/// The verdict of a run in words, so colour is never the only signal.
fn verdict_words(run: &RunSummaryView) -> &'static str {
    run.overall.map_or("No verdict", |v| v.label())
}

/// One list line per entry, with the selected entry marked and kept in view.
fn list(
    state: &AppState,
    title: String,
    lines: Vec<(String, Option<crate::domain::Severity>)>,
    selected: usize,
    height: u16,
) -> List<'_> {
    let window = usize::from(height.saturating_sub(2)).max(1);
    let start = window_start(selected, window);
    let items: Vec<ListItem<'_>> = lines
        .into_iter()
        .enumerate()
        .skip(start)
        .take(window)
        .map(|(index, (text, severity))| {
            let chosen = index == selected;
            let marker = if chosen {
                state.theme.glyphs.selection_indicator()
            } else {
                "  "
            };
            let style = if chosen {
                state.theme.selected_style()
            } else {
                severity.map_or_else(
                    || state.theme.primary_style(),
                    |s| state.theme.severity_style(s),
                )
            };
            ListItem::new(Line::from(Span::styled(format!("{marker}{text}"), style)))
        })
        .collect();
    List::new(items).block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(state.theme.border_style(true)),
    )
}

fn notice(state: &AppState, area: Rect, title: &str, text: &str, frame: &mut Frame<'_>) {
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(" {text}"),
            state.theme.muted_style(),
        )))
        .block(
            Block::default()
                .title(title.to_owned())
                .borders(Borders::ALL)
                .border_style(state.theme.border_style(false)),
        )
        .wrap(Wrap { trim: false }),
        area,
    );
}

fn site_line(site: &SiteView) -> String {
    let latest = site.latest().map_or_else(String::new, |r| {
        format!(
            "{}  {}",
            format_utc(r.recorded_at_unix_secs),
            verdict_words(r)
        )
    });
    format!(
        "{}  {}  latest {latest}",
        sanitize_line(&site.application, 48),
        plural(site.runs.len())
    )
}

fn run_line(run: &RunSummaryView) -> String {
    format!(
        "{}  {}  {} URL(s)  {}",
        format_utc(run.recorded_at_unix_secs),
        verdict_words(run),
        run.discovered_urls,
        sanitize_line(run.run.as_str(), 40)
    )
}

fn finding_line(finding: &FindingView) -> String {
    format!(
        "{} {}  {}",
        Theme::severity_badge(finding.severity),
        sanitize_line(&finding.rule_id, 32),
        sanitize_line(&finding.page_url, 60)
    )
}

fn site_detail(state: &AppState, site: &SiteView) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(Span::styled(" Site", state.theme.title_style())),
        Line::from(format!(
            " Application: {}",
            sanitize_line(&site.application, 90)
        )),
        Line::from(format!(" Runs:        {}", site.runs.len())),
    ];
    if let Some(latest) = site.latest() {
        lines.push(Line::from(format!(
            " Latest:      {}  {}",
            format_utc(latest.recorded_at_unix_secs),
            verdict_words(latest)
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " Enter lists the runs of this site.",
        state.theme.muted_style(),
    )));
    lines
}

fn run_detail(state: &AppState, run: &RunSummaryView) -> Vec<Line<'static>> {
    let policy = run
        .acceptance
        .map_or("No policy was evaluated", |outcome| outcome.label());
    vec![
        Line::from(Span::styled(" Run", state.theme.title_style())),
        Line::from(format!(
            " Id:          {}",
            sanitize_line(run.run.as_str(), 80)
        )),
        Line::from(format!(
            " Application: {}",
            sanitize_line(&run.application, 90)
        )),
        Line::from(format!(
            " Seed:        {}",
            sanitize_line(&run.seed_url, 90)
        )),
        Line::from(format!(
            " Recorded:    {}",
            format_utc(run.recorded_at_unix_secs)
        )),
        Line::from(format!(" Verdict:     {}", verdict_words(run))),
        Line::from(format!(" Policy:      {policy}")),
        Line::from(format!(" Discovered:  {} URL(s)", run.discovered_urls)),
        Line::from(format!(
            " Crawl:       {}",
            if run.complete {
                "complete"
            } else {
                "did not finish"
            }
        )),
        Line::from(""),
        Line::from(Span::styled(
            " Enter reads the findings of this run.",
            state.theme.muted_style(),
        )),
    ]
}

fn finding_detail(state: &AppState, finding: &FindingView) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!(" {} ", Theme::severity_badge(finding.severity)),
                state.theme.severity_style(finding.severity),
            ),
            Span::styled(
                format!(
                    " {} | confidence {}",
                    sanitize_line(&finding.rule_id, 60),
                    finding.confidence.label()
                ),
                state.theme.title_style(),
            ),
        ]),
        Line::from(format!(
            " Specialist: {}",
            sanitize_line(&finding.dwarf, 40)
        )),
        Line::from(format!(
            " Domain:     {}  |  Theme: {}",
            finding.domain.label(),
            finding.theme.label()
        )),
        Line::from(format!(
            " Page:       {}",
            sanitize_line(&finding.page_url, 90)
        )),
        Line::from(format!(
            " Title:      {}",
            sanitize_line(&finding.title, 120)
        )),
        Line::from(""),
        Line::from(Span::styled(" Observation:", state.theme.title_style())),
        Line::from(format!(" {}", sanitize_line(&finding.summary, 300))),
    ];
    if let Some(lifecycle) = finding.lifecycle_state {
        lines.push(Line::from(format!(" Lifecycle:  {}", lifecycle.label())));
    }
    if let Some(waiver) = &finding.waiver {
        lines.push(Line::from(format!(
            " Waived: {}",
            sanitize_line(&waiver.reason, 160)
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " Evidence:",
        state.theme.title_style(),
    )));
    if finding.evidence.is_empty() {
        lines.push(Line::from(" None was recorded for this finding."));
    }
    for (index, item) in finding.evidence.iter().enumerate() {
        lines.push(Line::from(format!(
            "  [{}] {}: {}",
            index + 1,
            sanitize_line(&item.source, 40),
            sanitize_line(&item.detail, 200)
        )));
        if let Some(excerpt) = &item.excerpt {
            let place = match (excerpt.line, excerpt.column) {
                (Some(line), Some(column)) => format!("{}:{line}:{column}", excerpt.location),
                (Some(line), None) => format!("{}:{line}", excerpt.location),
                _ => excerpt.location.clone(),
            };
            lines.push(Line::from(format!(
                "      at {}",
                sanitize_line(&place, 120)
            )));
            lines.push(Line::from(format!(
                "      {}",
                sanitize_line(&excerpt.snippet, 200)
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " Recommended remediation:",
        state.theme.title_style(),
    )));
    lines.push(Line::from(format!(
        " {}",
        finding.remediation.as_deref().map_or_else(
            || "The engine recorded none.".to_owned(),
            |t| sanitize_line(t, 300)
        )
    )));
    lines
}

/// What the run on screen is, in one line, above its findings.
fn opened_summary(state: &AppState) -> String {
    let Read::Ready(browse) = &state.runs.opened else {
        return String::new();
    };
    let coverage = &browse.detail.coverage;
    let verdict = verdict_words(&browse.detail.summary);
    let cut = if browse.truncated {
        "  |  the run holds more findings than were read"
    } else {
        ""
    };
    format!(
        "{verdict}  |  {} of {} discovered pages analysed, {}{cut}",
        coverage.analysed,
        coverage.discovered,
        if coverage.complete {
            "crawl complete"
        } else {
            "crawl did not finish"
        }
    )
}

/// What to say instead of the lists when the store has not answered, failed or holds nothing.
fn store_notice(state: &AppState) -> Option<String> {
    match &state.runs.sites {
        Read::NotAsked | Read::Reading => Some("Reading the evidence store…".to_owned()),
        Read::Failed(reason) => Some(format!(
            "The evidence store could not be read, so nothing is known about earlier runs: {}",
            sanitize_line(reason, 160)
        )),
        Read::Ready(sites) if sites.is_empty() => {
            Some("Nothing was recorded yet. Start a run with n to create the first one.".to_owned())
        }
        Read::Ready(_) => None,
    }
}

/// The two panes of one level: the list on the left and the details on the right.
struct Panes<'a> {
    list: List<'a>,
    list_area: Rect,
    detail: Vec<Line<'static>>,
}

fn sites_panes(state: &AppState, left: Rect) -> Panes<'_> {
    let runs = &state.runs;
    let cut = if runs.cut {
        " | older runs may be missing"
    } else {
        ""
    };
    Panes {
        list: list(
            state,
            format!(" SITES ({}){cut} ", runs.site_list().len()),
            runs.site_list()
                .iter()
                .map(|s| (site_line(s), None))
                .collect(),
            runs.site,
            left.height,
        ),
        list_area: left,
        detail: runs
            .current_site()
            .map_or_else(Vec::new, |site| site_detail(state, site)),
    }
}

fn runs_panes(state: &AppState, left: Rect) -> Panes<'_> {
    let runs = &state.runs;
    let site = runs.current_site();
    let title = site.map_or_else(String::new, |s| {
        format!(" RUNS OF {} ", sanitize_line(&s.application, 40))
    });
    let lines = site.map_or_else(Vec::new, |s| {
        s.runs.iter().map(|r| (run_line(r), None)).collect()
    });
    Panes {
        list: list(state, title, lines, runs.run, left.height),
        list_area: left,
        detail: runs
            .current_run()
            .map_or_else(Vec::new, |run| run_detail(state, run)),
    }
}

/// The findings of the opened run. Draws the line about the run itself above the list.
fn findings_panes<'a>(
    frame: &mut Frame<'_>,
    state: &'a AppState,
    browse: &RunBrowse,
    left: Rect,
) -> Panes<'a> {
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(3)])
        .split(left);
    frame.render_widget(
        Paragraph::new(Line::from(format!(" {}", opened_summary(state))))
            .block(
                Block::default()
                    .title(format!(
                        " RUN {} ",
                        sanitize_line(browse.detail.summary.run.as_str(), 40)
                    ))
                    .borders(Borders::ALL)
                    .border_style(state.theme.border_style(false)),
            )
            .wrap(Wrap { trim: false }),
        parts[0],
    );
    let lines = browse
        .findings
        .iter()
        .map(|f| (finding_line(f), Some(f.severity)))
        .collect();
    Panes {
        list: list(
            state,
            format!(" FINDINGS ({}) ", browse.findings.len()),
            lines,
            state.runs.finding,
            parts[1].height,
        ),
        list_area: parts[1],
        detail: state.runs.current_finding().map_or_else(
            || vec![Line::from(" This run recorded no finding.")],
            |f| finding_detail(state, f),
        ),
    }
}

pub(super) fn render_runs(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let runs = &state.runs;
    if let Some(text) = store_notice(state) {
        notice(state, area, " RUNS ", &text, frame);
        return;
    }
    let direction = if area.width >= 100 {
        Direction::Horizontal
    } else {
        Direction::Vertical
    };
    let columns = Layout::default()
        .direction(direction)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let panes = match (runs.level, &runs.opened) {
        (RunsLevel::Sites, _) => sites_panes(state, columns[0]),
        (RunsLevel::Runs, _) => runs_panes(state, columns[0]),
        (RunsLevel::Findings, Read::Ready(browse)) => {
            findings_panes(frame, state, browse, columns[0])
        }
        (RunsLevel::Findings, Read::Failed(reason)) => {
            let text = format!("The run could not be read: {}", sanitize_line(reason, 160));
            notice(state, area, " FINDINGS ", &text, frame);
            return;
        }
        (RunsLevel::Findings, _) => {
            notice(state, area, " FINDINGS ", "Reading the run…", frame);
            return;
        }
    };

    frame.render_widget(panes.list, panes.list_area);
    let detail_block = Block::default()
        .title(" DETAILS ([ / ] scroll, Esc goes up) ")
        .borders(Borders::ALL)
        .border_style(state.theme.border_style(false));
    frame.render_widget(
        Paragraph::new(panes.detail)
            .block(detail_block)
            .scroll((runs.scroll, 0))
            .wrap(Wrap { trim: false }),
        columns[1],
    );
}
