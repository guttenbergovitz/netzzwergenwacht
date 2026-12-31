//! Bar charts drawn as inline SVG from plain data.
//!
//! A chart shows counts the engine recorded, as bars. It computes no score and no average. Colour
//! is never the only signal: every bar has its name and its number in text, and every chart has
//! the same numbers in a table that a screen reader can read (ADR 0047). A bar can open the
//! findings it counts.

use dioxus::prelude::*;
use nzw_contracts::filter::FindingFilter;
use nzw_contracts::finding::Severity;
use nzw_contracts::theme::theme_tallies;
use nzw_contracts::trend::{TrendPoint, TrendView};
use nzw_contracts::verdict::DomainVerdict;
use nzw_contracts::workbench::FindingView;
use nzw_contracts::workbench::RunRef;

use crate::overview::{format_utc, severity_label};

/// The shade of a bar. It repeats what the label says, so it may be lost without loss of meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// A critical finding.
    Critical,
    /// A high finding.
    High,
    /// A medium finding.
    Medium,
    /// A low finding.
    Low,
    /// An informational finding.
    Info,
    /// A domain that passed.
    Passed,
    /// A domain that failed.
    Failed,
    /// A domain without enough evidence.
    Insufficient,
    /// A domain none of whose checks ran. Hatched, so it is never read as a pass.
    NotEvaluated,
    /// A domain whose evidence could not be collected.
    ExecutionError,
    /// A domain with no rule that applies.
    NotApplicable,
    /// A domain whose findings were waived.
    Waived,
}

impl Tone {
    const fn slug(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Insufficient => "insufficient",
            Self::NotEvaluated => "not-evaluated",
            Self::ExecutionError => "execution-error",
            Self::NotApplicable => "not-applicable",
            Self::Waived => "waived",
        }
    }
}

impl From<DomainVerdict> for Tone {
    fn from(verdict: DomainVerdict) -> Self {
        match verdict {
            DomainVerdict::Pass => Self::Passed,
            DomainVerdict::Fail => Self::Failed,
            DomainVerdict::InsufficientEvidence => Self::Insufficient,
            DomainVerdict::NotEvaluated => Self::NotEvaluated,
            DomainVerdict::ExecutionError => Self::ExecutionError,
            DomainVerdict::NotApplicable => Self::NotApplicable,
            DomainVerdict::Waived => Self::Waived,
        }
    }
}

impl From<Severity> for Tone {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Critical => Self::Critical,
            Severity::High => Self::High,
            Severity::Medium => Self::Medium,
            Severity::Low => Self::Low,
            Severity::Info => Self::Info,
        }
    }
}

/// One bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarRow {
    /// What the bar counts, in words.
    pub label: String,
    /// The count.
    pub value: usize,
    /// More about the bar, in words, such as the pages or the worst severity.
    pub detail: String,
    /// The shade.
    pub tone: Tone,
    /// The filter that opens the findings the bar counts, when it can.
    pub opens: Option<FindingFilter>,
}

/// A value as a whole percentage of `max`, never above 100. Nothing to compare with is zero.
#[must_use]
pub fn percent(value: usize, max: usize) -> u32 {
    if max == 0 {
        return 0;
    }
    if value >= max {
        return 100;
    }
    // Widened first, so a very large count cannot overflow the multiplication.
    let share = u128::try_from(value).unwrap_or(0) * 100 / u128::try_from(max).unwrap_or(1);
    u32::try_from(share).unwrap_or(100)
}

const SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

/// One bar per severity, the most severe first, including those with no findings, so a missing
/// bar is never mistaken for a missing category.
#[must_use]
pub fn severity_rows(findings: &[FindingView]) -> Vec<BarRow> {
    SEVERITIES
        .into_iter()
        .map(|severity| BarRow {
            label: severity_label(severity).to_owned(),
            value: findings.iter().filter(|f| f.severity == severity).count(),
            detail: String::new(),
            tone: Tone::from(severity),
            opens: Some(FindingFilter {
                severity: Some(severity),
                ..FindingFilter::default()
            }),
        })
        .collect()
}

/// The worst `limit` themes as bars, in the printed order of the themes, and how many themes were
/// left out.
#[must_use]
pub fn theme_rows(findings: &[FindingView], limit: usize) -> (Vec<BarRow>, usize) {
    let tallies = theme_tallies(findings);
    let hidden = tallies.len().saturating_sub(limit);
    let rows = tallies
        .into_iter()
        .take(limit)
        .map(|tally| BarRow {
            label: tally.theme.label().to_owned(),
            value: tally.findings,
            detail: format!(
                "{} page(s), worst {}",
                tally.pages,
                severity_label(tally.worst)
            ),
            tone: Tone::from(tally.worst),
            opens: Some(FindingFilter {
                theme: Some(tally.theme),
                ..FindingFilter::default()
            }),
        })
        .collect();
    (rows, hidden)
}

/// A bar chart with its table. `onopen` receives the filter of the bar that was chosen.
#[component]
pub fn BarChart(
    caption: String,
    rows: Vec<BarRow>,
    empty: String,
    onopen: EventHandler<FindingFilter>,
) -> Element {
    let max = rows.iter().map(|row| row.value).max().unwrap_or(0);
    if rows.is_empty() {
        return rsx! {
            figure { class: "nzw-chart",
                if !caption.is_empty() {
                    figcaption { "{caption}" }
                }
                p { "{empty}" }
            }
        };
    }
    rsx! {
        figure { class: "nzw-chart",
            if !caption.is_empty() {
                figcaption { "{caption}" }
            }
            ul { class: "nzw-bars",
                for (index , row) in rows.iter().enumerate() {
                    li { key: "{index}", class: "nzw-bar-row",
                        {bar_label(row, onopen)}
                        svg {
                            class: "nzw-bar",
                            view_box: "0 0 100 8",
                            preserve_aspect_ratio: "none",
                            role: "img",
                            "aria-label": "{row.label}: {row.value}",
                            rect { class: "nzw-bar-track", width: "100", height: "8" }
                            rect {
                                class: "nzw-bar-fill tone-{row.tone.slug()}",
                                width: "{percent(row.value, max)}",
                                height: "8",
                            }
                        }
                        span { class: "nzw-bar-value", "{row.value}" }
                    }
                }
            }
            details {
                summary { "Show as table" }
                table { class: "nzw-table",
                    thead {
                        tr {
                            th { scope: "col", "Name" }
                            th { scope: "col", "Count" }
                            th { scope: "col", "More" }
                        }
                    }
                    tbody {
                        for (index , row) in rows.iter().enumerate() {
                            tr { key: "{index}",
                                td { "{row.label}" }
                                td { "{row.value}" }
                                td { "{row.detail}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn bar_label(row: &BarRow, onopen: EventHandler<FindingFilter>) -> Element {
    match row.opens.clone() {
        Some(filter) => rsx! {
            button {
                class: "nzw-link nzw-bar-label",
                r#type: "button",
                onclick: move |_| onopen.call(filter.clone()),
                "{row.label}"
                if !row.detail.is_empty() {
                    span { class: "nzw-bar-detail", "{row.detail}" }
                }
            }
        },
        None => rsx! {
            span { class: "nzw-bar-label",
                "{row.label}"
                if !row.detail.is_empty() {
                    span { class: "nzw-bar-detail", "{row.detail}" }
                }
            }
        },
    }
}

/// One part of a stacked column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnSegment {
    /// What the part counts, in words.
    pub name: &'static str,
    /// The count.
    pub value: usize,
    /// The shade.
    pub tone: Tone,
}

/// One column of a stacked column chart: one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    /// The run the column stands for.
    pub run: RunRef,
    /// When it was recorded, short.
    pub label: String,
    /// The parts, bottom to top.
    pub segments: Vec<ColumnSegment>,
    /// What a reader must know about this column, in words: that the crawl was partial, or that
    /// no verdicts were recorded.
    pub note: Option<String>,
    /// Whether this is the run the dashboard shows.
    pub is_anchor: bool,
}

impl Column {
    /// The height of the column in counts.
    #[must_use]
    pub fn total(&self) -> usize {
        self.segments.iter().map(|s| s.value).sum()
    }
}

/// When a run was recorded, as `YYYY-MM-DD HH:MM`.
fn short_time(unix_secs: u64) -> String {
    format_utc(unix_secs).trim_end_matches(" UTC").to_owned()
}

fn partial_note(point: &TrendPoint) -> Option<String> {
    (!point.complete).then(|| {
        format!(
            "partial: {} of {} pages, so fewer findings",
            point.analysed, point.discovered
        )
    })
}

/// A column per run for the findings by severity, the most severe at the bottom.
#[must_use]
pub fn severity_columns(view: &TrendView) -> Vec<Column> {
    view.points
        .iter()
        .map(|point| Column {
            run: point.run.clone(),
            label: short_time(point.recorded_at_unix_secs),
            segments: SEVERITIES
                .into_iter()
                .map(|severity| ColumnSegment {
                    name: severity_label(severity),
                    value: point.findings.of(severity),
                    tone: Tone::from(severity),
                })
                .collect(),
            note: partial_note(point),
            is_anchor: point.run == view.anchor,
        })
        .collect()
}

const VERDICTS: [DomainVerdict; 7] = [
    DomainVerdict::Fail,
    DomainVerdict::ExecutionError,
    DomainVerdict::InsufficientEvidence,
    DomainVerdict::NotEvaluated,
    DomainVerdict::Waived,
    DomainVerdict::NotApplicable,
    DomainVerdict::Pass,
];

/// A column per run for the domains by verdict. A run recorded without verdicts has no segments
/// and says so, which is not the same as a run with no domains.
#[must_use]
pub fn verdict_columns(view: &TrendView) -> Vec<Column> {
    view.points
        .iter()
        .map(|point| {
            let (segments, missing) = point.verdicts.map_or((Vec::new(), true), |counts| {
                (
                    VERDICTS
                        .into_iter()
                        .map(|verdict| ColumnSegment {
                            name: verdict.label(),
                            value: counts.of(verdict),
                            tone: Tone::from(verdict),
                        })
                        .collect(),
                    false,
                )
            });
            let note = match (missing, partial_note(point)) {
                (true, _) => Some("no verdicts were recorded".to_owned()),
                (false, partial) => partial,
            };
            Column {
                run: point.run.clone(),
                label: short_time(point.recorded_at_unix_secs),
                segments,
                note,
                is_anchor: point.run == view.anchor,
            }
        })
        .collect()
}

/// The fill of a part. A domain that was not evaluated is hatched, so it cannot be mistaken for
/// one that passed.
fn fill_of(tone: Tone) -> &'static str {
    if tone == Tone::NotEvaluated {
        "url(#nzw-hatch)"
    } else {
        ""
    }
}

/// Stacked columns, one per run, with a legend and a table of the same numbers. A column chosen
/// reports its run to `onchoose`.
#[component]
pub fn StackedColumns(
    caption: String,
    columns: Vec<Column>,
    onchoose: EventHandler<RunRef>,
) -> Element {
    let max = columns.iter().map(Column::total).max().unwrap_or(0);
    let mut legend: Vec<(&'static str, Tone)> = Vec::new();
    for segment in columns.iter().flat_map(|c| &c.segments) {
        if !legend.iter().any(|(name, _)| *name == segment.name) {
            legend.push((segment.name, segment.tone));
        }
    }
    rsx! {
        figure { class: "nzw-chart",
            figcaption { "{caption}" }
            svg {
                width: "0",
                height: "0",
                "aria-hidden": "true",
                defs {
                    pattern {
                        id: "nzw-hatch",
                        width: "3",
                        height: "3",
                        pattern_units: "userSpaceOnUse",
                        pattern_transform: "rotate(45)",
                        rect { width: "3", height: "3", fill: "none" }
                        line { x1: "0", y1: "0", x2: "0", y2: "3", stroke: "currentColor", stroke_width: "1.2" }
                    }
                }
            }
            ul { class: "nzw-columns",
                for (index , column) in columns.iter().enumerate() {
                    li { key: "{index}", class: "nzw-column",
                        {column_button(column, max, onchoose)}
                    }
                }
            }
            ul { class: "nzw-legend",
                for (name , tone) in legend.iter() {
                    li { key: "{name}",
                        svg {
                            class: "nzw-swatch",
                            view_box: "0 0 10 10",
                            "aria-hidden": "true",
                            rect {
                                class: "tone-{tone.slug()}",
                                fill: fill_of(*tone),
                                width: "10",
                                height: "10",
                            }
                        }
                        " {name}"
                    }
                }
            }
            details {
                summary { "Show as table" }
                table { class: "nzw-table",
                    thead {
                        tr {
                            th { scope: "col", "Run recorded" }
                            for (name , _) in legend.iter() {
                                th { key: "{name}", scope: "col", "{name}" }
                            }
                            th { scope: "col", "Note" }
                        }
                    }
                    tbody {
                        for (index , column) in columns.iter().enumerate() {
                            tr { key: "{index}",
                                td { "{column.label}" }
                                for (name , _) in legend.iter() {
                                    td { key: "{name}", "{table_cell(column, name)}" }
                                }
                                td { "{column.note.as_deref().unwrap_or_default()}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The count of one part in a column, or why there is none.
fn table_cell(column: &Column, name: &str) -> String {
    column
        .segments
        .iter()
        .find(|s| s.name == name)
        .map_or_else(|| "not recorded".to_owned(), |s| s.value.to_string())
}

fn column_button(column: &Column, max: usize, onchoose: EventHandler<RunRef>) -> Element {
    // Segments are stacked from the bottom, so each edge is a share of the tallest column and no
    // rounding opens a gap between two parts.
    let mut below = 0_usize;
    let rects: Vec<(u32, u32, Tone)> = column
        .segments
        .iter()
        .map(|segment| {
            let bottom = percent(below, max);
            below += segment.value;
            let top = percent(below, max);
            (100 - top, top - bottom, segment.tone)
        })
        .collect();
    let total = column.total();
    let summary = column
        .note
        .as_ref()
        .map_or_else(|| format!("{total}"), |note| format!("{total}, {note}"));
    let run = column.run.clone();
    let label = format!("{}: {summary}", column.label);
    rsx! {
        button {
            class: "nzw-col",
            r#type: "button",
            "aria-label": "{label}",
            "aria-current": if column.is_anchor { "true" } else { "false" },
            onclick: move |_| onchoose.call(run.clone()),
            span { class: "nzw-col-total", "{total}" }
            svg {
                class: "nzw-col-bar",
                view_box: "0 0 10 100",
                preserve_aspect_ratio: "none",
                role: "img",
                "aria-hidden": "true",
                rect { class: "nzw-col-track", width: "10", height: "100" }
                for (index , (y , height , tone)) in rects.into_iter().enumerate() {
                    rect {
                        key: "{index}",
                        class: "nzw-col-fill tone-{tone.slug()}",
                        fill: fill_of(tone),
                        y: "{y}",
                        width: "10",
                        height: "{height}",
                    }
                }
            }
            span { class: "nzw-col-label", "{column.label}" }
            if let Some(note) = column.note.as_ref() {
                span { class: "nzw-col-note", "{note}" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::finding::Confidence;
    use nzw_contracts::theme::Theme;
    use nzw_contracts::verdict::QualityDomain;

    fn finding(theme: Theme, page: &str, severity: Severity) -> FindingView {
        FindingView {
            page_url: page.to_owned(),
            finding_index: 0,
            domain: QualityDomain::SurfaceSecurity,
            theme,
            rule_id: "r".to_owned(),
            dwarf: "SicherheitsZwerg".to_owned(),
            severity,
            confidence: Confidence::High,
            title: String::new(),
            summary: String::new(),
            remediation: None,
            evidence: Vec::new(),
            waiver: None,
            lifecycle_state: None,
        }
    }

    fn render(rows: Vec<BarRow>) -> String {
        #[derive(Props, Clone, PartialEq)]
        struct P {
            rows: Vec<BarRow>,
        }
        let mut dom = VirtualDom::new_with_props(
            |p: P| {
                rsx! {
                    BarChart {
                        caption: "Findings by severity".to_owned(),
                        rows: p.rows,
                        empty: "Nothing to chart.".to_owned(),
                        onopen: |_| {},
                    }
                }
            },
            P { rows },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn a_share_is_a_whole_percentage_that_never_leaves_zero_to_one_hundred() {
        assert_eq!(percent(0, 10), 0);
        assert_eq!(percent(5, 10), 50);
        assert_eq!(percent(10, 10), 100);
        assert_eq!(percent(99, 10), 100, "a value above the maximum is clamped");
        assert_eq!(
            percent(3, 0),
            0,
            "nothing to compare with is not a full bar"
        );
        assert_eq!(percent(usize::MAX, usize::MAX), 100);
    }

    #[test]
    fn every_severity_has_a_bar_including_those_with_none_and_the_counts_add_up() {
        let all = vec![
            finding(Theme::Cookies, "a", Severity::High),
            finding(Theme::Cookies, "b", Severity::High),
            finding(Theme::Other, "a", Severity::Low),
        ];
        let rows = severity_rows(&all);
        let labels: Vec<_> = rows.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(labels, ["Critical", "High", "Medium", "Low", "Info"]);
        assert_eq!(rows.iter().map(|r| r.value).sum::<usize>(), all.len());
        assert_eq!(rows[1].value, 2);
        assert_eq!(rows[0].value, 0, "an empty severity is a zero, not a gap");
        assert_eq!(
            rows[1].opens.as_ref().and_then(|f| f.severity),
            Some(Severity::High)
        );
    }

    #[test]
    fn the_worst_themes_come_first_and_the_ones_left_out_are_counted() {
        let all = vec![
            finding(Theme::Cookies, "a", Severity::Low),
            finding(Theme::SecurityHeaders, "a", Severity::Critical),
            finding(Theme::SecurityHeaders, "b", Severity::Low),
            finding(Theme::HtmlStructure, "a", Severity::Info),
        ];
        let (rows, hidden) = theme_rows(&all, 2);
        let labels: Vec<_> = rows.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(labels, ["Security headers", "Cookies"]);
        assert_eq!(hidden, 1);
        assert_eq!(rows[0].value, 2);
        assert_eq!(rows[0].detail, "2 page(s), worst Critical");
        assert_eq!(
            rows[0].opens.as_ref().and_then(|f| f.theme),
            Some(Theme::SecurityHeaders)
        );
        assert_eq!(theme_rows(&[], 8), (Vec::new(), 0));
    }

    #[test]
    fn a_chart_has_text_labels_numbers_and_the_same_numbers_in_a_table() {
        let all = vec![
            finding(Theme::Cookies, "a", Severity::High),
            finding(Theme::Cookies, "b", Severity::High),
            finding(Theme::Other, "a", Severity::Low),
        ];
        let html = render(severity_rows(&all));
        assert!(html.contains("Findings by severity"), "{html}");
        assert!(html.contains("aria-label=\"High: 2\""), "{html}");
        assert!(html.contains("<summary>Show as table</summary>"), "{html}");
        assert!(html.contains("<td>High</td><td>2</td>"), "{html}");
        assert!(html.contains("<td>Critical</td><td>0</td>"), "{html}");
        assert!(html.contains("tone-high"), "{html}");
        // The longest bar is full and the others are proportional.
        assert!(html.contains("width=\"100\""), "{html}");
        assert!(html.contains("width=\"50\""), "{html}");
    }

    #[test]
    fn an_empty_chart_says_so_instead_of_drawing_nothing() {
        let html = render(Vec::new());
        assert!(html.contains("Nothing to chart."), "{html}");
        assert!(!html.contains("<svg"), "{html}");
    }

    fn trend() -> TrendView {
        use nzw_contracts::trend::{SeverityCounts, SkippedRuns, VerdictCounts};
        let point = |id: &str, at: u64, high: usize, low: usize, verdicts, complete| TrendPoint {
            run: RunRef(id.to_owned()),
            recorded_at_unix_secs: at,
            findings: SeverityCounts {
                high,
                low,
                ..SeverityCounts::default()
            },
            verdicts,
            analysed: if complete { 5 } else { 2 },
            discovered: 5,
            complete,
        };
        TrendView {
            anchor: RunRef("c".to_owned()),
            points: vec![
                point(
                    "a",
                    1_700_000_000,
                    4,
                    2,
                    Some(VerdictCounts {
                        failed: 2,
                        passed: 5,
                        not_evaluated: 4,
                        ..VerdictCounts::default()
                    }),
                    true,
                ),
                point("b", 1_700_086_400, 1, 1, None, false),
                point(
                    "c",
                    1_700_172_800,
                    2,
                    2,
                    Some(VerdictCounts {
                        failed: 1,
                        passed: 6,
                        not_evaluated: 4,
                        ..VerdictCounts::default()
                    }),
                    true,
                ),
            ],
            comparable_total: 3,
            skipped: SkippedRuns::default(),
        }
    }

    fn render_columns(columns: Vec<Column>) -> String {
        #[derive(Props, Clone, PartialEq)]
        struct P {
            columns: Vec<Column>,
        }
        let mut dom = VirtualDom::new_with_props(
            |p: P| {
                rsx! {
                    StackedColumns {
                        caption: "Over time".to_owned(),
                        columns: p.columns,
                        onchoose: |_| {},
                    }
                }
            },
            P { columns },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn a_column_per_run_holds_the_counts_the_run_recorded_and_the_anchor_is_marked() {
        let columns = severity_columns(&trend());
        assert_eq!(columns.len(), 3);
        assert_eq!(columns[0].total(), 6);
        assert_eq!(columns[0].label, "2023-11-14 22:13");
        assert_eq!(
            columns.iter().map(|c| c.is_anchor).collect::<Vec<_>>(),
            [false, false, true]
        );
        let high = columns[0]
            .segments
            .iter()
            .find(|s| s.name == "High")
            .expect("a segment");
        assert_eq!(high.value, 4);
    }

    #[test]
    fn a_partial_run_says_so_and_a_run_without_verdicts_is_not_a_run_without_domains() {
        let findings = severity_columns(&trend());
        assert_eq!(findings[0].note, None);
        assert_eq!(
            findings[1].note.as_deref(),
            Some("partial: 2 of 5 pages, so fewer findings")
        );
        let verdicts = verdict_columns(&trend());
        assert_eq!(
            verdicts[1].note.as_deref(),
            Some("no verdicts were recorded")
        );
        assert!(
            verdicts[1].segments.is_empty(),
            "nothing is invented for it"
        );
        assert_eq!(verdicts[0].total(), 11);
        let not_evaluated = verdicts[0]
            .segments
            .iter()
            .find(|s| s.name == "Not evaluated")
            .expect("a segment");
        assert_eq!(
            (not_evaluated.value, not_evaluated.tone),
            (4, Tone::NotEvaluated)
        );
    }

    #[test]
    fn the_columns_are_drawn_with_a_legend_labels_and_the_same_numbers_in_a_table() {
        let html = render_columns(verdict_columns(&trend()));
        assert!(html.contains("Over time"), "{html}");
        assert!(
            html.contains("aria-label=\"2023-11-14 22:13: 11\""),
            "{html}"
        );
        assert!(
            html.contains("2023-11-15 22:13: 0, no verdicts were recorded"),
            "{html}"
        );
        assert!(html.contains("aria-current=\"true\""), "{html}");
        assert!(
            html.contains("tone-not-evaluated"),
            "a hatched shade of its own: {html}"
        );
        assert!(html.contains("<li>"), "{html}");
        assert!(
            html.contains("Not evaluated"),
            "the legend names it: {html}"
        );
        assert!(html.contains("<summary>Show as table</summary>"), "{html}");
        assert!(html.contains("<td>2023-11-14 22:13</td>"), "{html}");
        assert!(html.contains("no verdicts were recorded</td>"), "{html}");
        assert!(
            html.contains("<td>not recorded</td>"),
            "a run without verdicts has no number to put in the table: {html}"
        );
    }

    #[test]
    fn stacked_parts_meet_without_a_gap_and_the_tallest_column_fills_the_chart() {
        let html = render_columns(severity_columns(&trend()));
        // The tallest column holds 6: 4 high and 2 low. Edges are whole percentages of the column,
        // 66 and 100, so the parts are 66 and 34 and meet at y = 34.
        assert!(
            html.contains("y=\"34\" width=\"10\" height=\"66\""),
            "{html}"
        );
        assert!(
            html.contains("y=\"0\" width=\"10\" height=\"34\""),
            "{html}"
        );
        assert!(
            html.contains("y=\"0\""),
            "the top of the tallest column is the top: {html}"
        );
    }
}
