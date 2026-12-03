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
use nzw_contracts::workbench::FindingView;

use crate::overview::severity_label;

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
}

impl Tone {
    const fn slug(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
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
                figcaption { "{caption}" }
                p { "{empty}" }
            }
        };
    }
    rsx! {
        figure { class: "nzw-chart",
            figcaption { "{caption}" }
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
    let detail = if row.detail.is_empty() {
        String::new()
    } else {
        format!(" ({})", row.detail)
    };
    match row.opens.clone() {
        Some(filter) => rsx! {
            button {
                class: "nzw-link nzw-bar-label",
                r#type: "button",
                onclick: move |_| onopen.call(filter.clone()),
                "{row.label}{detail}"
            }
        },
        None => rsx! {
            span { class: "nzw-bar-label", "{row.label}{detail}" }
        },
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
}
