//! The dashboard of one run: where it hurts, and where to start.
//!
//! It shows what the engine recorded for the run the Findings and Evidence screens show: a tile
//! for each quality domain with the verdict the engine gave it, the findings by severity and the
//! themes with the most serious findings. Nothing here is computed beyond counting findings the
//! screen has: no score, no average, and a domain that was not evaluated looks like exactly that.
//! Every tile and bar opens the findings it counts.

use dioxus::prelude::*;
use nzw_contracts::filter::FindingFilter;
use nzw_contracts::verdict::QualityDomain;
use nzw_contracts::workbench::{DomainView, VerdictsView};

use crate::VerdictBadge;
use crate::charts::{BarChart, severity_rows, theme_rows};
use crate::components::Panel;
use crate::findings::{FindingsData, FindingsState, latest_button, run_notice};
use crate::overview::{acceptance_label, format_utc};

/// How many themes the dashboard charts. The rest are on the Findings screen.
pub const DASHBOARD_THEMES: usize = 8;

/// The dashboard. `onopen` receives the filter of the tile or bar that was chosen, and the host
/// shows the Findings screen narrowed by it.
#[component]
pub fn Dashboard(
    state: FindingsState,
    onlatest: EventHandler<()>,
    onopen: EventHandler<FindingFilter>,
) -> Element {
    match state {
        FindingsState::Loaded(data) => loaded(&data, onlatest, onopen),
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
    onlatest: EventHandler<()>,
    onopen: EventHandler<FindingFilter>,
) -> Element {
    let (themes, hidden) = theme_rows(&data.findings, DASHBOARD_THEMES);
    rsx! {
        {header(data, onlatest)}
        Panel { title: "Where it hurts".to_owned(),
            {domain_map(data.verdicts.as_ref(), onopen)}
            BarChart {
                caption: "Findings by severity".to_owned(),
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
            dl { class: "nzw-facts",
                dt { "Run" }
                dd { code { "{data.run.as_str()}" } }
                if let Some(summary) = data.run_summary.as_ref() {
                    dt { "Application" }
                    dd { code { "{summary.application}" } }
                }
                if let Some(recorded) = recorded {
                    dt { "Recorded" }
                    dd { "{recorded}" }
                }
                if let Some(analysed) = analysed {
                    dt { "Coverage" }
                    dd { "{analysed}" }
                }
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

fn domain_map(verdicts: Option<&VerdictsView>, onopen: EventHandler<FindingFilter>) -> Element {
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
                        {tile(domain, verdicts.domains.iter().find(|d| d.domain == domain), onopen)}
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

fn tile(
    domain: QualityDomain,
    view: Option<&DomainView>,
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
}
