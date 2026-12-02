//! The product overview: what is known about the product, and what is not.
//!
//! It shows the latest recorded run exactly as the engine recorded it: the verdicts, the policy
//! outcome, the coverage and the limitations. It decides nothing and averages nothing. A product
//! that was never audited says so and shows no verdict, because absence of an audit is not
//! evidence of health.

use dioxus::prelude::*;
use nzw_contracts::finding::Severity;
use nzw_contracts::verdict::AcceptanceOutcome;
use nzw_contracts::workbench::{CoverageView, FindingView, OverviewView};

use crate::components::Panel;
use crate::{LEGEND, VerdictBadge, verdict_label};

/// What the overview has to show right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverviewState {
    /// The evidence store is being read.
    Loading,
    /// The evidence store could not be read. Nothing is claimed about the product.
    Unavailable(String),
    /// Nothing was ever recorded.
    NeverAudited,
    /// The latest run.
    Loaded(Box<OverviewView>),
}

/// The words for a policy outcome.
#[must_use]
pub const fn acceptance_label(outcome: AcceptanceOutcome) -> &'static str {
    match outcome {
        AcceptanceOutcome::Pass => "Passed",
        AcceptanceOutcome::Fail => "Failed",
        AcceptanceOutcome::InsufficientEvidence => "Insufficient evidence",
        AcceptanceOutcome::Error => "Execution error",
    }
}

/// A style-friendly name for a policy outcome, matching the verdict classes.
#[must_use]
pub const fn acceptance_slug(outcome: AcceptanceOutcome) -> &'static str {
    match outcome {
        AcceptanceOutcome::Pass => "pass",
        AcceptanceOutcome::Fail => "fail",
        AcceptanceOutcome::InsufficientEvidence => "insufficient-evidence",
        AcceptanceOutcome::Error => "execution-error",
    }
}

/// The words for a severity.
#[must_use]
pub const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Info",
    }
}

/// Formats Unix seconds as `YYYY-MM-DD HH:MM UTC`.
#[must_use]
pub fn format_utc(unix_secs: u64) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(i64::MAX / 2);
    let seconds_of_day = unix_secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        seconds_of_day / 3_600,
        seconds_of_day % 3_600 / 60
    )
}

/// Why a crawl ended, as far as the record says.
#[must_use]
pub fn stop_cause(coverage: &CoverageView) -> &'static str {
    match (coverage.cancelled_by_request, coverage.deadline_reached) {
        (Some(true), _) => "Stopped by a cancellation request.",
        (_, Some(true)) => "Stopped by the time limit.",
        (Some(false), Some(false)) if coverage.complete => "Ran to completion.",
        (Some(false), Some(false)) if coverage.budget_exhausted => {
            "Stopped by a page, depth or queue bound."
        }
        (Some(false), Some(false)) => "Ended with pages skipped or failed.",
        _ => "Why the crawl stopped was not recorded for this run.",
    }
}

fn findings_rows(findings: &[FindingView]) -> Element {
    rsx! {
        for (index, finding) in findings.iter().enumerate() {
            tr { key: "{index}",
                td { "{severity_label(finding.severity)}" }
                td { "{finding.title}" }
                td { "{finding.rule_id}" }
                td { "{finding.page_url}" }
            }
        }
    }
}

/// The overview of the product's latest audit.
#[component]
pub fn ProductOverview(state: OverviewState) -> Element {
    match state {
        OverviewState::Loading => rsx! {
            Panel { title: "Product".to_owned(), p { "Reading the evidence store…" } }
        },
        OverviewState::Unavailable(reason) => rsx! {
            Panel { title: "Product".to_owned(),
                p { "The evidence store could not be read, so nothing is known about this product." }
                p { class: "nzw-notice", "{reason}" }
            }
        },
        OverviewState::NeverAudited => rsx! {
            Panel { title: "Product".to_owned(),
                h3 { "Not audited" }
                p { "No audit has been run. Nothing is known about this product yet." }
            }
        },
        OverviewState::Loaded(overview) => loaded(&overview),
    }
}

fn loaded(overview: &OverviewView) -> Element {
    let run = &overview.run;
    let summary = &run.summary;
    let coverage = &run.coverage;
    let recorded = format_utc(summary.recorded_at_unix_secs);
    rsx! {
        Panel { title: "Product".to_owned(),
            dl { class: "nzw-facts",
                dt { "Application" }
                dd { "{summary.application}" }
                dt { "Seed" }
                dd { "{summary.seed_url}" }
                dt { "Last run" }
                dd { "{summary.run.as_str()}, recorded {recorded}" }
            }
        }
        {readiness(overview)}
        {domains(overview)}
        Panel { title: "Critical and high findings".to_owned(),
            if overview.serious_findings.is_empty() {
                p { "No critical or high findings were recorded for this run." }
            } else {
                table { class: "nzw-table",
                    thead {
                        tr {
                            th { scope: "col", "Severity" }
                            th { scope: "col", "Finding" }
                            th { scope: "col", "Rule" }
                            th { scope: "col", "Page" }
                        }
                    }
                    tbody { {findings_rows(&overview.serious_findings)} }
                }
                if overview.serious_findings_truncated {
                    p { class: "nzw-notice", "The list is cut at its bound. More findings exist." }
                }
            }
        }
        Panel { title: "Coverage".to_owned(),
            dl { class: "nzw-facts",
                dt { "Analysed" }
                dd { "{coverage.analysed} of {coverage.discovered} discovered" }
                dt { "Failed" }
                dd { "{coverage.failed}" }
                dt { "Skipped by a bound" }
                dd { "{coverage.skipped_budget}" }
                dt { "Refused by robots.txt" }
                dd { "{coverage.robots_blocked}" }
                dt { "Ended" }
                dd { "{stop_cause(coverage)}" }
            }
        }
        {limitations(overview)}
        Panel { title: "Changes since the previous audit".to_owned(),
            p { "Comparison with an earlier audit is not available yet. No change is claimed." }
        }
        Panel { title: "How to read a verdict".to_owned(),
            ul {
                for verdict in LEGEND {
                    li { key: "{verdict_label(verdict)}", VerdictBadge { verdict } }
                }
            }
        }
    }
}

fn readiness(overview: &OverviewView) -> Element {
    let verdicts = overview.run.verdicts.as_ref();
    rsx! {
        Panel { title: "Release readiness".to_owned(),
            match verdicts {
                None => rsx! {
                    p { "This run was recorded without verdicts, so no readiness is shown." }
                },
                Some(verdicts) => rsx! {
                    dl { class: "nzw-facts",
                        dt { "Policy outcome" }
                        dd {
                            match verdicts.acceptance.as_ref() {
                                None => rsx! { "No policy was evaluated for this run." },
                                Some(acceptance) => rsx! {
                                    span {
                                        class: "verdict verdict-{acceptance_slug(acceptance.outcome)}",
                                        "{acceptance_label(acceptance.outcome)}"
                                    }
                                },
                            }
                        }
                        dt { "Overall verdict" }
                        dd { VerdictBadge { verdict: verdicts.overall } }
                    }
                    if let Some(acceptance) = verdicts.acceptance.as_ref() {
                        if !acceptance.violations.is_empty() {
                            ul {
                                for (index, violation) in acceptance.violations.iter().enumerate() {
                                    li { key: "{index}", "{violation}" }
                                }
                            }
                        }
                    }
                },
            }
        }
    }
}

fn domains(overview: &OverviewView) -> Element {
    rsx! {
        Panel { title: "Quality domains".to_owned(),
            match overview.run.verdicts.as_ref() {
                None => rsx! { p { "No domain verdicts were recorded for this run." } },
                Some(verdicts) => rsx! {
                    table { class: "nzw-table",
                        thead {
                            tr {
                                th { scope: "col", "Domain" }
                                th { scope: "col", "Verdict" }
                                th { scope: "col", "Critical or high" }
                                th { scope: "col", "Medium" }
                                th { scope: "col", "Why" }
                            }
                        }
                        tbody {
                            for domain in verdicts.domains.iter() {
                                tr { key: "{domain.domain.label()}",
                                    td { "{domain.domain.label()}" }
                                    td { VerdictBadge { verdict: domain.verdict } }
                                    td { "{domain.critical_high}" }
                                    td { "{domain.medium}" }
                                    td { "{domain.rationale}" }
                                }
                            }
                        }
                    }
                },
            }
        }
    }
}

fn limitations(overview: &OverviewView) -> Element {
    let recorded: Vec<&String> = overview
        .run
        .verdicts
        .iter()
        .flat_map(|verdicts| verdicts.blockers.iter().chain(verdicts.limitations.iter()))
        .collect();
    rsx! {
        Panel { title: "Known limitations".to_owned(),
            ul {
                for (index, text) in recorded.iter().enumerate() {
                    li { key: "{index}", "{text}" }
                }
                li {
                    "Automated checks cannot prove accessibility or legal compliance, and a pass is "
                    "not a statement that the product is free of defects."
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::verdict::{DomainVerdict, QualityDomain};
    use nzw_contracts::workbench::{
        AcceptanceView, DomainView, RunDetailView, RunRef, RunSummaryView, VerdictsView,
    };

    #[test]
    fn unix_seconds_are_written_as_utc_dates() {
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(
            format_utc(951_782_400),
            "2000-02-29 00:00 UTC",
            "a leap day"
        );
        assert_eq!(format_utc(1_700_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(format_utc(4_102_444_799), "2099-12-31 23:59 UTC");
    }

    #[test]
    fn every_outcome_and_severity_has_its_own_words() {
        use AcceptanceOutcome::{Error, Fail, InsufficientEvidence, Pass};
        let outcomes: std::collections::BTreeSet<_> = [Pass, Fail, InsufficientEvidence, Error]
            .map(acceptance_label)
            .into();
        assert_eq!(outcomes.len(), 4);
        let severities: std::collections::BTreeSet<_> = [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ]
        .map(severity_label)
        .into();
        assert_eq!(severities.len(), 5);
    }

    fn coverage(
        complete: bool,
        budget_exhausted: bool,
        deadline: Option<bool>,
        cancelled: Option<bool>,
    ) -> CoverageView {
        CoverageView {
            discovered: 5,
            fetched: 4,
            analysed: 4,
            failed: 0,
            skipped_budget: 1,
            cancelled: 0,
            robots_blocked: 0,
            complete,
            budget_exhausted,
            deadline_reached: deadline,
            cancelled_by_request: cancelled,
        }
    }

    #[test]
    fn the_stop_cause_is_only_stated_when_it_was_recorded() {
        assert_eq!(
            stop_cause(&coverage(false, false, Some(false), Some(true))),
            "Stopped by a cancellation request."
        );
        assert_eq!(
            stop_cause(&coverage(false, false, Some(true), Some(false))),
            "Stopped by the time limit."
        );
        assert_eq!(
            stop_cause(&coverage(true, false, Some(false), Some(false))),
            "Ran to completion."
        );
        assert_eq!(
            stop_cause(&coverage(false, true, Some(false), Some(false))),
            "Stopped by a page, depth or queue bound."
        );
        assert_eq!(
            stop_cause(&coverage(false, false, None, None)),
            "Why the crawl stopped was not recorded for this run.",
            "an older run's cause is unknown, not 'completed'"
        );
    }

    fn fixture(acceptance: Option<AcceptanceOutcome>, with_verdicts: bool) -> OverviewView {
        let summary = RunSummaryView {
            run: RunRef("app-scan-1".to_owned()),
            application: "http://example.test/".to_owned(),
            seed_url: "http://example.test/".to_owned(),
            recorded_at_unix_secs: 1_700_000_000,
            complete: false,
            discovered_urls: 5,
            overall: Some(DomainVerdict::Fail),
            acceptance,
        };
        let verdicts = VerdictsView {
            overall: DomainVerdict::Fail,
            domains: vec![DomainView {
                domain: QualityDomain::SurfaceSecurity,
                verdict: DomainVerdict::Fail,
                critical_high: 2,
                medium: 1,
                low_info: 0,
                checks_unavailable: 0,
                rationale: "2 critical/high and 1 medium finding(s) observed.".to_owned(),
            }],
            blockers: vec!["Surface Security: 2 critical/high finding(s)".to_owned()],
            limitations: vec!["Bounded crawl covered 4/5 discovered URL(s).".to_owned()],
            acceptance: acceptance.map(|outcome| AcceptanceView {
                outcome,
                violations: vec!["1 critical finding exceeds the threshold".to_owned()],
                waived_findings: 0,
            }),
        };
        OverviewView {
            run: RunDetailView {
                summary,
                coverage: coverage(false, true, Some(false), Some(false)),
                verdicts: with_verdicts.then_some(verdicts),
            },
            serious_findings: vec![FindingView {
                page_url: "http://example.test/".to_owned(),
                rule_id: "sec.headers.csp".to_owned(),
                dwarf: "SicherheitsZwerg".to_owned(),
                severity: Severity::High,
                confidence: nzw_contracts::finding::Confidence::High,
                title: "Content-Security-Policy is missing".to_owned(),
                summary: String::new(),
                remediation: None,
                evidence: Vec::new(),
            }],
            serious_findings_truncated: false,
        }
    }

    fn render(state: OverviewState) -> String {
        let mut dom = VirtualDom::new_with_props(ProductOverview, ProductOverviewProps { state });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn a_product_that_was_never_audited_shows_no_verdict_and_nothing_green() {
        let html = render(OverviewState::NeverAudited);
        assert!(
            html.contains("Not audited") && html.contains("No audit has been run"),
            "{html}"
        );
        assert!(
            !html.contains("verdict-"),
            "no verdict marker of any colour: {html}"
        );
        assert!(!html.contains("Passed"), "{html}");
    }

    #[test]
    fn an_unreadable_store_claims_nothing_about_the_product() {
        let html = render(OverviewState::Unavailable("disk gone".to_owned()));
        assert!(html.contains("nothing is known about this product") && html.contains("disk gone"));
        assert!(!html.contains("verdict-"));
    }

    #[test]
    fn a_recorded_run_is_shown_as_recorded() {
        let html = render(OverviewState::Loaded(Box::new(fixture(
            Some(AcceptanceOutcome::Fail),
            true,
        ))));
        for expected in [
            "http://example.test/",
            "app-scan-1, recorded 2023-11-14 22:13 UTC",
            "Policy outcome",
            "verdict-fail",
            "Surface Security",
            "2 critical/high and 1 medium finding(s) observed.",
            "Content-Security-Policy is missing",
            "sec.headers.csp",
            "4 of 5 discovered",
            "Stopped by a page, depth or queue bound.",
            "1 critical finding exceeds the threshold",
            "Bounded crawl covered 4/5 discovered URL(s).",
            "cannot prove accessibility or legal compliance",
            "Insufficient evidence",
            "Not evaluated",
            "Execution error",
            "Comparison with an earlier audit is not available yet",
        ] {
            assert!(html.contains(expected), "missing {expected:?}: {html}");
        }
    }

    #[test]
    fn a_run_without_a_policy_says_so_instead_of_inventing_an_outcome() {
        let html = render(OverviewState::Loaded(Box::new(fixture(None, true))));
        assert!(
            html.contains("No policy was evaluated for this run."),
            "{html}"
        );
    }

    #[test]
    fn a_run_recorded_without_verdicts_shows_none() {
        let html = render(OverviewState::Loaded(Box::new(fixture(None, false))));
        assert!(html.contains("recorded without verdicts"), "{html}");
        assert!(html.contains("No domain verdicts were recorded"), "{html}");
    }

    #[test]
    fn a_cut_findings_list_says_it_is_cut() {
        let mut overview = fixture(Some(AcceptanceOutcome::Fail), true);
        overview.serious_findings_truncated = true;
        let html = render(OverviewState::Loaded(Box::new(overview)));
        assert!(html.contains("cut at its bound"), "{html}");
    }
}
