//! The dashboard of one run: where it hurts, and where to start.
//!
//! It shows what the engine recorded for the run the Findings and Evidence screens show: a tile
//! for each quality domain with the verdict the engine gave it, the findings by severity and the
//! themes with the most serious findings. Nothing here is computed beyond counting findings the
//! screen has: no score, no average, and a domain that was not evaluated looks like exactly that.
//! Every tile and bar opens the findings it counts.

use dioxus::prelude::*;
use nzw_contracts::filter::FindingFilter;
use nzw_contracts::summary::SummaryView;
use nzw_contracts::trend::TrendView;
use nzw_contracts::verdict::QualityDomain;
use nzw_contracts::workbench::{DomainView, FindingView, RunRef, VerdictsView};

use crate::VerdictBadge;
use crate::charts::{
    BarChart, StackedColumns, severity_columns, severity_rows, theme_rows, verdict_columns,
};
use crate::components::Panel;
use crate::findings::{FindingsData, FindingsState, latest_button, run_notice};
use crate::overview::{acceptance_label, format_utc};

/// How many themes the dashboard charts. The rest are on the Findings screen.
pub const DASHBOARD_THEMES: usize = 8;

/// What the trend row has to show right now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TrendState {
    /// The earlier runs are being read.
    #[default]
    Loading,
    /// They could not be read. Nothing is claimed about earlier runs.
    Unavailable(String),
    /// The comparable runs up to the shown one.
    Loaded(Box<TrendView>),
}

/// What the summary at the top of the dashboard shows.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum SummaryState {
    /// The summary is being written.
    #[default]
    Loading,
    /// It could not be written. Nothing is claimed about the run.
    Unavailable(String),
    /// The lines of the summary, each with the fact it states.
    Loaded(Box<SummaryView>),
}

/// The dashboard. `onopen` receives the filter of the tile or bar that was chosen, and the host
/// shows the Findings screen narrowed by it.
#[component]
pub fn Dashboard(
    state: FindingsState,
    onlatest: EventHandler<()>,
    onopen: EventHandler<FindingFilter>,
    #[props(default)] trend: TrendState,
    #[props(default)] summary: SummaryState,
    #[props(default)] onchoose: EventHandler<RunRef>,
) -> Element {
    match state {
        FindingsState::Loaded(data) => loaded(&data, &summary, &trend, onlatest, onopen, onchoose),
        FindingsState::Loading => rsx! {
            Panel { title: "Dashboard".to_owned(), p { "Reading the evidence store…" } }
        },
        FindingsState::Unavailable(reason) => rsx! {
            Panel { title: "Dashboard".to_owned(),
                p { class: "nzw-notice",
                    "The evidence store could not be read, so nothing is known about the run: {reason}"
                }
                {latest_button(onlatest)}
            }
        },
        FindingsState::NoRun => rsx! {
            Panel { title: "Dashboard".to_owned(),
                p { "Nothing was audited yet, so there is nothing to show. Start an audit to see where the application stands." }
            }
        },
    }
}

fn loaded(
    data: &FindingsData,
    summary: &SummaryState,
    trend: &TrendState,
    onlatest: EventHandler<()>,
    onopen: EventHandler<FindingFilter>,
    onchoose: EventHandler<RunRef>,
) -> Element {
    let (themes, hidden) = theme_rows(&data.findings, DASHBOARD_THEMES);
    rsx! {
        {header(data, onlatest)}
        {summary_panel(summary)}
        Panel { title: "Where it hurts".to_owned(),
            {domain_map(data.verdicts.as_ref(), &data.findings, onopen)}
        }
        div { class: "nzw-grid-2",
        Panel { title: "Findings by severity".to_owned(),
            BarChart {
                caption: String::new(),
                rows: severity_rows(&data.findings),
                empty: "The run recorded no findings.".to_owned(),
                onopen,
            }
        }
        Panel { title: "Where to start".to_owned(),
            BarChart {
                caption: "Themes with the most serious findings".to_owned(),
                rows: themes,
                empty: "The run recorded no findings, so there is no theme to start with.".to_owned(),
                onopen,
            }
            if hidden > 0 {
                p { class: "nzw-hint", "{hidden} more theme(s) are on the Findings screen." }
            }
        }
        }
        {over_time(trend, onchoose)}
    }
}

/// How the runs that were left out of a trend are said, one reason after another.
fn skipped_sentence(skipped: &nzw_contracts::trend::SkippedRuns) -> Option<String> {
    if skipped.total() == 0 {
        return None;
    }
    let mut reasons = Vec::new();
    if skipped.different_application > 0 {
        reasons.push(format!(
            "{} of another application",
            skipped.different_application
        ));
    }
    if skipped.different_seed > 0 {
        reasons.push(format!("{} from another seed", skipped.different_seed));
    }
    if skipped.different_bounds > 0 {
        reasons.push(format!(
            "{} under other page or depth limits",
            skipped.different_bounds
        ));
    }
    Some(format!(
        "{} earlier run(s) are left out because they did not audit the same thing the same way: {}.",
        skipped.total(),
        reasons.join(", ")
    ))
}

/// The summary: the sentences as one paragraph, and under it the fact each sentence states.
fn summary_panel(summary: &SummaryState) -> Element {
    let view = match summary {
        SummaryState::Loading => {
            return rsx! {
                Panel { title: "Summary".to_owned(), p { "Writing the summary…" } }
            };
        }
        SummaryState::Unavailable(reason) => {
            return rsx! {
                Panel { title: "Summary".to_owned(),
                    p { class: "nzw-notice",
                        "The summary could not be written, so nothing is said about the run: {reason}"
                    }
                }
            };
        }
        SummaryState::Loaded(view) => view,
    };
    if view.lines.is_empty() {
        return rsx! {
            Panel { title: "Summary".to_owned(),
                p { "The run recorded nothing the summary can state." }
            }
        };
    }
    let paragraph = view
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    rsx! {
        Panel { title: "Summary".to_owned(),
            p { class: "nzw-summary", "{paragraph}" }
            details { class: "nzw-summary-facts",
                summary { "Show the facts behind this" }
                ul {
                    for line in view.lines.iter() {
                        li { key: "{line.text}",
                            "{line.text}"
                            small { "{line.fact}" }
                        }
                    }
                }
            }
        }
    }
}

fn over_time(trend: &TrendState, onchoose: EventHandler<RunRef>) -> Element {
    let view = match trend {
        TrendState::Loading => {
            return rsx! {
                Panel { title: "Over time".to_owned(), p { "Reading earlier runs…" } }
            };
        }
        TrendState::Unavailable(reason) => {
            return rsx! {
                Panel { title: "Over time".to_owned(),
                    p { class: "nzw-notice",
                        "Earlier runs could not be read, so nothing is known about the trend: {reason}"
                    }
                }
            };
        }
        TrendState::Loaded(view) => view,
    };
    let skipped = skipped_sentence(&view.skipped);
    if view.points.len() < 2 {
        let count = view.points.len();
        return rsx! {
            Panel { title: "Over time".to_owned(),
                p {
                    "A trend needs at least two runs that audited the same thing the same way. There is {count} so far."
                }
                if let Some(skipped) = skipped {
                    p { class: "nzw-hint", "{skipped}" }
                }
            }
        };
    }
    let shown = view.points.len();
    let total = view.comparable_total;
    let any_partial = view.points.iter().any(|p| !p.complete);
    rsx! {
        Panel { title: "Over time".to_owned(),
            p { "Runs that audited the same application the same way, oldest first. Select a column to look at that run." }
            if total > shown {
                p { class: "nzw-hint", "Showing the latest {shown} of {total} comparable runs." }
            }
            if any_partial {
                p { class: "nzw-notice",
                    "A run marked partial crawled fewer pages than it discovered, so it has fewer findings for that reason."
                }
            }
            if let Some(skipped) = skipped {
                p { class: "nzw-hint", "{skipped}" }
            }
            div { class: "nzw-grid-2",
                StackedColumns {
                    caption: "Findings by severity".to_owned(),
                    columns: severity_columns(view),
                    onchoose,
                }
                StackedColumns {
                    caption: "Quality domains by verdict".to_owned(),
                    columns: verdict_columns(view),
                    onchoose,
                }
            }
        }
    }
}

fn header(data: &FindingsData, onlatest: EventHandler<()>) -> Element {
    let recorded = data
        .run_summary
        .as_ref()
        .map(|summary| format_utc(summary.recorded_at_unix_secs));
    let plaque = data
        .verdicts
        .as_ref()
        .and_then(|verdicts| verdicts.acceptance.as_ref())
        .map(|acceptance| acceptance_label(acceptance.outcome));
    let analysed = data.coverage.as_ref().map(|c| {
        format!(
            "{} of {} discovered. {}",
            c.analysed,
            c.discovered,
            c.stop_cause()
        )
    });
    rsx! {
        Panel { title: "Dashboard".to_owned(),
            {run_notice(data, onlatest)}
            if data.truncated {
                p { class: "nzw-notice",
                    "The run holds more findings than were read, so the charts cover only what was read."
                }
            }
            dl { class: "nzw-runbar",
                div {
                    dt { "Run" }
                    dd { code { "{data.run.as_str()}" } }
                }
                if let Some(summary) = data.run_summary.as_ref() {
                    div {
                        dt { "Application" }
                        dd { code { "{summary.application}" } }
                    }
                }
                if let Some(recorded) = recorded {
                    div {
                        dt { "Recorded" }
                        dd { "{recorded}" }
                    }
                }
                if let Some(analysed) = analysed {
                    div {
                        dt { "Coverage" }
                        dd { "{analysed}" }
                    }
                }
                div {
                    dt { "Policy" }
                    dd {
                        if let Some(plaque) = plaque {
                            "{plaque}"
                        } else {
                            "No policy outcome was recorded for this run."
                        }
                    }
                }
            }
        }
    }
}

fn domain_map(
    verdicts: Option<&VerdictsView>,
    findings: &[FindingView],
    onopen: EventHandler<FindingFilter>,
) -> Element {
    let Some(verdicts) = verdicts else {
        return rsx! {
            p { "This run was recorded without verdicts, and none is computed afterwards." }
        };
    };
    rsx! {
        figure { class: "nzw-chart",
            figcaption { "Quality domains" }
            ul { class: "nzw-tiles",
                for domain in QualityDomain::ALL {
                    li { key: "{domain.label()}",
                        {tile(domain, verdicts.domains.iter().find(|d| d.domain == domain), &raised_by(findings, domain), onopen)}
                    }
                }
            }
            details {
                summary { "Show as table" }
                table { class: "nzw-table",
                    thead {
                        tr {
                            th { scope: "col", "Domain" }
                            th { scope: "col", "Verdict" }
                            th { scope: "col", "Critical or high" }
                            th { scope: "col", "Medium" }
                            th { scope: "col", "Low or info" }
                            th { scope: "col", "Checks not run" }
                        }
                    }
                    tbody {
                        for domain in verdicts.domains.iter() {
                            tr { key: "{domain.domain.label()}",
                                td { "{domain.domain.label()}" }
                                td { "{domain.verdict.label()}" }
                                td { "{domain.critical_high}" }
                                td { "{domain.medium}" }
                                td { "{domain.low_info}" }
                                td { "{domain.checks_unavailable}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The Zwerge that raised a finding in the domain, by name. A domain without findings names none,
/// because nothing says who looked at it.
fn raised_by(findings: &[FindingView], domain: QualityDomain) -> String {
    let names: std::collections::BTreeSet<&str> = findings
        .iter()
        .filter(|f| f.domain == domain)
        .map(|f| f.dwarf.as_str())
        .collect();
    names.into_iter().collect::<Vec<_>>().join(", ")
}

fn tile(
    domain: QualityDomain,
    view: Option<&DomainView>,
    raised: &str,
    onopen: EventHandler<FindingFilter>,
) -> Element {
    let filter = FindingFilter {
        domain: Some(domain),
        ..FindingFilter::default()
    };
    let name = domain.label();
    rsx! {
        button {
            class: "nzw-tile",
            "data-state": if view.is_some() { "judged" } else { "off" },
            r#type: "button",
            onclick: move |_| onopen.call(filter.clone()),
            span { class: "nzw-tile-name", "{name}" }
            if let Some(view) = view {
                VerdictBadge { verdict: view.verdict }
                span { class: "nzw-tile-counts",
                    "{view.critical_high} critical or high, {view.medium} medium, {view.low_info} low or info"
                }
                if view.checks_unavailable > 0 {
                    span { class: "nzw-tile-counts", "{view.checks_unavailable} check(s) not run" }
                }
                if !raised.is_empty() {
                    span { class: "nzw-tile-counts nzw-tile-zwerg", "Raised by {raised}" }
                }
            } else {
                span { class: "nzw-tile-counts", "Not part of this run's verdicts" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::finding::{Confidence, Severity};
    use nzw_contracts::theme::Theme;
    use nzw_contracts::verdict::{AcceptanceOutcome, DomainVerdict};
    use nzw_contracts::workbench::{
        AcceptanceView, CoverageView, FindingView, RunRef, RunSummaryView,
    };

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

    fn domain(domain: QualityDomain, verdict: DomainVerdict, high: usize) -> DomainView {
        DomainView {
            domain,
            verdict,
            critical_high: high,
            medium: 1,
            low_info: 2,
            checks_unavailable: usize::from(verdict == DomainVerdict::NotEvaluated) * 3,
            rationale: String::new(),
        }
    }

    fn data() -> FindingsData {
        FindingsData {
            run: RunRef("run-1".to_owned()),
            run_summary: Some(RunSummaryView {
                run: RunRef("run-1".to_owned()),
                application: "https://x.test".to_owned(),
                seed_url: "https://x.test/".to_owned(),
                recorded_at_unix_secs: 1_700_000_000,
                complete: true,
                discovered_urls: 3,
                overall: Some(DomainVerdict::Fail),
                acceptance: Some(AcceptanceOutcome::Fail),
            }),
            verdicts: Some(VerdictsView {
                overall: DomainVerdict::Fail,
                domains: vec![
                    domain(QualityDomain::SurfaceSecurity, DomainVerdict::Fail, 3),
                    domain(QualityDomain::Accessibility, DomainVerdict::NotEvaluated, 0),
                ],
                blockers: Vec::new(),
                limitations: Vec::new(),
                acceptance: Some(AcceptanceView {
                    outcome: AcceptanceOutcome::Fail,
                    violations: Vec::new(),
                    waived_findings: 0,
                }),
            }),
            coverage: Some(CoverageView {
                discovered: 3,
                fetched: 3,
                analysed: 3,
                failed: 0,
                skipped_budget: 0,
                cancelled: 0,
                robots_blocked: 0,
                complete: true,
                budget_exhausted: false,
                deadline_reached: Some(false),
                cancelled_by_request: Some(false),
            }),
            findings: vec![
                finding(Theme::SecurityHeaders, "a", Severity::High),
                finding(Theme::SecurityHeaders, "b", Severity::Medium),
                finding(Theme::Cookies, "a", Severity::Low),
            ],
            truncated: false,
            waived_findings: None,
            waivers_recorded: true,
            is_latest: true,
            resources: Vec::new(),
            resources_truncated: false,
        }
    }

    fn render(state: FindingsState) -> String {
        fn app(state: FindingsState) -> Element {
            rsx! { Dashboard { state, onlatest: |()| {}, onopen: |_| {} } }
        }
        let mut dom = VirtualDom::new_with_props(app, state);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    fn summary_of(lines: &[(&str, &str)]) -> SummaryState {
        use nzw_contracts::summary::{SummaryLine, SummaryTopic};
        SummaryState::Loaded(Box::new(SummaryView {
            run: RunRef("run-1".to_owned()),
            lines: lines
                .iter()
                .map(|(text, fact)| SummaryLine {
                    topic: SummaryTopic::StartWith,
                    text: (*text).to_owned(),
                    fact: (*fact).to_owned(),
                })
                .collect(),
        }))
    }

    fn render_summary(summary: SummaryState) -> String {
        #[derive(Props, Clone, PartialEq)]
        struct Held {
            summary: SummaryState,
        }
        #[expect(
            non_snake_case,
            reason = "Dioxus component function uses the framework's PascalCase naming convention"
        )]
        fn App(held: Held) -> Element {
            rsx! {
                Dashboard {
                    state: FindingsState::Loaded(Box::new(data())),
                    summary: held.summary,
                    onlatest: |()| {},
                    onopen: |_| {},
                }
            }
        }
        let mut dom = VirtualDom::new_with_props(App, Held { summary });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn the_summary_is_one_paragraph_with_each_fact_behind_a_keyboard_reachable_control() {
        let html = render_summary(summary_of(&[
            ("The crawl did not finish.", "Coverage: complete: no"),
            ("Failed: Privacy.", "Verdict Failed: Privacy"),
        ]));
        assert!(
            html.contains(
                "<p class=\"nzw-summary\">The crawl did not finish. Failed: Privacy.</p>"
            ),
            "{html}"
        );
        assert!(
            html.contains("<summary>Show the facts behind this</summary>"),
            "{html}"
        );
        assert!(
            html.contains("<small>Coverage: complete: no</small>"),
            "{html}"
        );
        assert!(
            html.contains("<small>Verdict Failed: Privacy</small>"),
            "{html}"
        );
        let summary_at = html.find("nzw-summary").expect("summary");
        let hurts_at = html.find("Where it hurts").expect("panel");
        assert!(summary_at < hurts_at, "the summary comes before the tiles");
    }

    #[test]
    fn a_summary_that_is_loading_failed_or_empty_claims_nothing_about_the_run() {
        let loading = render_summary(SummaryState::Loading);
        assert!(loading.contains("Writing the summary"), "{loading}");
        let failed = render_summary(SummaryState::Unavailable("disk".to_owned()));
        assert!(
            failed.contains("so nothing is said about the run: disk"),
            "{failed}"
        );
        let empty = render_summary(summary_of(&[]));
        assert!(
            empty.contains("The run recorded nothing the summary can state."),
            "{empty}"
        );
        for html in [&loading, &failed, &empty] {
            assert!(!html.contains("nzw-summary-facts"), "{html}");
        }
    }

    #[test]
    fn every_domain_has_a_tile_with_the_engines_words_and_counts_and_opens_its_findings() {
        let html = render(FindingsState::Loaded(Box::new(data())));
        assert_eq!(
            html.matches("class=\"nzw-tile\"").count(),
            QualityDomain::ALL.len(),
            "{html}"
        );
        assert!(
            html.contains("3 critical or high, 1 medium, 2 low or info"),
            "{html}"
        );
        assert!(html.contains("3 check(s) not run"), "{html}");
        assert!(html.contains("Not evaluated"), "{html}");
        assert!(
            html.contains("Not part of this run&#39;s verdicts")
                || html.contains("Not part of this run's verdicts"),
            "{html}"
        );
    }

    #[test]
    fn a_tile_names_the_zwerg_that_raised_a_finding_in_its_domain_and_no_other() {
        let html = render(FindingsState::Loaded(Box::new(data())));
        assert_eq!(
            html.matches("Raised by SicherheitsZwerg").count(),
            1,
            "only the domain with findings names a Zwerg: {html}"
        );
        assert!(!html.contains("Raised by </span>"), "{html}");
    }

    #[test]
    fn a_domain_that_was_not_evaluated_is_not_drawn_like_a_passed_one() {
        let html = render(FindingsState::Loaded(Box::new(data())));
        assert!(html.contains("verdict-not-evaluated"), "{html}");
        assert!(
            !html.contains("verdict-pass"),
            "no domain here passed: {html}"
        );
    }

    #[test]
    fn the_header_states_the_run_its_coverage_and_the_policy_in_words() {
        let html = render(FindingsState::Loaded(Box::new(data())));
        assert!(html.contains("2023-11-14 22:13 UTC"), "{html}");
        assert!(
            html.contains("3 of 3 discovered. Ran to completion."),
            "{html}"
        );
        assert!(html.contains("<dt>Policy</dt><dd>Failed</dd>"), "{html}");
        assert!(!html.contains("not the latest run"), "{html}");
    }

    #[test]
    fn the_charts_count_the_findings_by_severity_and_theme_with_tables() {
        let html = render(FindingsState::Loaded(Box::new(data())));
        assert!(html.contains("aria-label=\"High: 1\""), "{html}");
        assert!(html.contains("Security headers"), "{html}");
        assert!(
            html.contains("<td>Security headers</td><td>2</td>"),
            "{html}"
        );
        assert!(html.matches("Show as table").count() >= 3, "{html}");
    }

    #[test]
    fn a_run_without_verdicts_says_so_and_still_charts_its_findings() {
        let mut bare = data();
        bare.verdicts = None;
        let html = render(FindingsState::Loaded(Box::new(bare)));
        assert!(
            html.contains("recorded without verdicts, and none is computed afterwards"),
            "{html}"
        );
        assert!(!html.contains("nzw-tile"), "{html}");
        assert!(html.contains("aria-label=\"High: 1\""), "{html}");
        assert!(html.contains("No policy outcome was recorded"), "{html}");
    }

    #[test]
    fn a_cut_run_and_an_older_run_say_so() {
        let mut cut = data();
        cut.truncated = true;
        cut.is_latest = false;
        let html = render(FindingsState::Loaded(Box::new(cut)));
        assert!(
            html.contains("the charts cover only what was read"),
            "{html}"
        );
        assert!(html.contains("This is not the latest run."), "{html}");
    }

    #[test]
    fn a_run_with_no_findings_says_so_instead_of_drawing_empty_charts() {
        let mut none = data();
        none.findings.clear();
        let html = render(FindingsState::Loaded(Box::new(none)));
        assert!(
            html.contains("The run recorded no findings, so there is no theme to start with."),
            "{html}"
        );
    }

    #[test]
    fn a_screen_without_a_run_claims_nothing() {
        for (state, words) in [
            (FindingsState::Loading, "Reading the evidence store"),
            (FindingsState::NoRun, "Nothing was audited yet"),
            (
                FindingsState::Unavailable("disk gone".to_owned()),
                "nothing is known about the run: disk gone",
            ),
        ] {
            let html = render(state);
            assert!(html.contains(words), "{html}");
            assert!(!html.contains("nzw-tile"), "{html}");
        }
    }

    fn trend_of(points: usize, total: usize) -> TrendView {
        use nzw_contracts::trend::{SeverityCounts, SkippedRuns, TrendPoint, VerdictCounts};
        TrendView {
            anchor: RunRef(format!("r{points}")),
            points: (1..=points)
                .map(|n| TrendPoint {
                    run: RunRef(format!("r{n}")),
                    recorded_at_unix_secs: 1_700_000_000 + 86_400 * u64::try_from(n).unwrap_or(0),
                    findings: SeverityCounts {
                        high: n,
                        ..SeverityCounts::default()
                    },
                    verdicts: Some(VerdictCounts {
                        passed: 3,
                        failed: n,
                        ..VerdictCounts::default()
                    }),
                    analysed: if n == 2 { 1 } else { 3 },
                    discovered: 3,
                    complete: n != 2,
                })
                .collect(),
            comparable_total: total,
            skipped: SkippedRuns {
                different_application: 2,
                different_seed: 0,
                different_bounds: 1,
            },
        }
    }

    fn render_with_trend(trend: TrendState) -> String {
        #[derive(Props, Clone, PartialEq)]
        struct P {
            trend: TrendState,
        }
        let mut dom = VirtualDom::new_with_props(
            |p: P| {
                rsx! {
                    Dashboard {
                        state: FindingsState::Loaded(Box::new(data())),
                        onlatest: |()| {},
                        onopen: |_| {},
                        trend: p.trend,
                        onchoose: |_| {},
                    }
                }
            },
            P { trend },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn two_comparable_runs_make_two_charts_with_the_skipped_runs_and_the_partial_run_explained() {
        let html = render_with_trend(TrendState::Loaded(Box::new(trend_of(3, 3))));
        assert!(html.contains("<h2>Over time</h2>"), "{html}");
        assert!(
            html.contains("Findings by severity") && html.contains("Quality domains by verdict"),
            "{html}"
        );
        assert_eq!(
            html.matches("class=\"nzw-col\"").count(),
            6,
            "a column per run in each chart"
        );
        assert!(
            html.contains("A run marked partial crawled fewer pages than it discovered"),
            "{html}"
        );
        assert!(
            html.contains("partial: 1 of 3 pages, so fewer findings"),
            "{html}"
        );
        assert!(
            html.contains("3 earlier run(s) are left out because they did not audit the same thing the same way: 2 of another application, 1 under other page or depth limits."),
            "{html}"
        );
        assert!(
            !html.contains("Showing the latest"),
            "every comparable run is shown: {html}"
        );
    }

    #[test]
    fn a_trend_that_is_cut_says_how_many_comparable_runs_there_are() {
        let html = render_with_trend(TrendState::Loaded(Box::new(trend_of(3, 19))));
        assert!(
            html.contains("Showing the latest 3 of 19 comparable runs."),
            "{html}"
        );
    }

    #[test]
    fn fewer_than_two_comparable_runs_is_said_and_no_chart_is_drawn() {
        let html = render_with_trend(TrendState::Loaded(Box::new(trend_of(1, 1))));
        assert!(html.contains("A trend needs at least two runs"), "{html}");
        assert!(html.contains("There is 1 so far."), "{html}");
        assert!(!html.contains("class=\"nzw-col\""), "{html}");
        assert!(
            html.contains("3 earlier run(s) are left out"),
            "the skipped runs are still said: {html}"
        );
    }

    #[test]
    fn a_trend_that_cannot_be_read_claims_nothing() {
        let loading = render_with_trend(TrendState::Loading);
        assert!(loading.contains("Reading earlier runs"), "{loading}");
        let failed = render_with_trend(TrendState::Unavailable("disk gone".to_owned()));
        assert!(
            failed.contains("nothing is known about the trend: disk gone"),
            "{failed}"
        );
        assert!(!failed.contains("class=\"nzw-col\""), "{failed}");
    }
}
