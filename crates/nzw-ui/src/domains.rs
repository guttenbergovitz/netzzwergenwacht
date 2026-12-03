//! The quality domains screen: how each domain fared, and why.
//!
//! Every domain the engine assessed appears with its own verdict and the engine's reason. A
//! domain whose checks never ran reads "Not evaluated", never "Passed", and a domain whose
//! evidence could not be collected reads "Execution error". There is no score and no average:
//! the aggregate comes from the engine and is shown as it is.

use dioxus::prelude::*;
use nzw_contracts::verdict::{DomainVerdict, QualityDomain};
use nzw_contracts::workbench::{DomainView, OverviewView};

use crate::components::Panel;
use crate::overview::{OverviewState, not_loaded};
use crate::{VerdictBadge, verdict_label};

/// Every verdict, in the order the screen explains them.
const EXPLAINED: [DomainVerdict; 7] = [
    DomainVerdict::Pass,
    DomainVerdict::Fail,
    DomainVerdict::InsufficientEvidence,
    DomainVerdict::NotEvaluated,
    DomainVerdict::ExecutionError,
    DomainVerdict::NotApplicable,
    DomainVerdict::Waived,
];

/// What a verdict means, in a sentence that does not flatter it.
#[must_use]
pub const fn verdict_meaning(verdict: DomainVerdict) -> &'static str {
    match verdict {
        DomainVerdict::Pass => {
            "No blocking defect was observed and the evidence needed was captured."
        }
        DomainVerdict::Fail => "At least one critical or high finding was observed.",
        DomainVerdict::InsufficientEvidence => {
            "Some results exist, but checks are missing, so a pass cannot be asserted."
        }
        DomainVerdict::NotEvaluated => {
            "None of the checks in the domain ran. This is a gap in coverage, not a pass."
        }
        DomainVerdict::ExecutionError => {
            "The evidence could not be collected because a collector failed. This is a fault in the audit and says nothing about the product."
        }
        DomainVerdict::NotApplicable => "No rule applies to this run.",
        DomainVerdict::Waived => "Findings were waived under a documented exception.",
    }
}

/// How many domains have each verdict, for the verdicts that occur.
#[must_use]
pub fn verdict_counts(domains: &[DomainView]) -> Vec<(DomainVerdict, usize)> {
    EXPLAINED
        .into_iter()
        .filter_map(|verdict| {
            let count = domains.iter().filter(|d| d.verdict == verdict).count();
            (count > 0).then_some((verdict, count))
        })
        .collect()
}

/// A caveat the engine's verdict cannot carry by itself.
#[must_use]
pub const fn domain_caveat(domain: QualityDomain) -> Option<&'static str> {
    match domain {
        QualityDomain::Accessibility => Some(
            "Automated checks cannot prove conformance with WCAG or the European Accessibility Act.",
        ),
        _ => None,
    }
}

/// How each quality domain fared in the latest run.
#[component]
pub fn QualityDomains(state: OverviewState) -> Element {
    match state {
        OverviewState::Loaded(overview) => detail(&overview),
        other => not_loaded(&other, "Quality domains"),
    }
}

fn detail(overview: &OverviewView) -> Element {
    let Some(verdicts) = overview.run.verdicts.as_ref() else {
        return rsx! {
            Panel { title: "Quality domains".to_owned(),
                p { "No domain verdicts were recorded for this run." }
            }
        };
    };
    let counts = verdict_counts(&verdicts.domains);
    rsx! {
        Panel { title: "Quality domains".to_owned(),
            p { class: "nzw-with-icon",
                "Overall:"
                VerdictBadge { verdict: verdicts.overall }
            }
            p { "The overall verdict comes from the engine and never hides a failure. There is no score." }
            ul { class: "nzw-tally",
                for (verdict , count) in counts {
                    li { key: "{verdict_label(verdict)}",
                        VerdictBadge { verdict }
                        " {count}"
                    }
                }
            }
            table { class: "nzw-table",
                caption { "One row per domain the engine assessed" }
                thead {
                    tr {
                        th { scope: "col", "Domain" }
                        th { scope: "col", "Verdict" }
                        th { scope: "col", "Critical or high" }
                        th { scope: "col", "Medium" }
                        th { scope: "col", "Low or info" }
                        th { scope: "col", "Checks not run" }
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
                            td { "{domain.low_info}" }
                            td { "{domain.checks_unavailable}" }
                            td {
                                "{domain.rationale}"
                                if let Some(caveat) = domain_caveat(domain.domain) {
                                    p { class: "nzw-notice", "{caveat}" }
                                }
                            }
                        }
                    }
                }
            }
        }
        Panel { title: "What the verdicts mean".to_owned(),
            dl { class: "nzw-facts",
                for verdict in EXPLAINED {
                    dt { key: "{verdict_label(verdict)}", VerdictBadge { verdict } }
                    dd { "{verdict_meaning(verdict)}" }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::fixture;

    fn render(state: OverviewState) -> String {
        let mut dom = VirtualDom::new_with_props(QualityDomains, QualityDomainsProps { state });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    fn loaded() -> OverviewState {
        OverviewState::Loaded(Box::new(fixture(None, true)))
    }

    #[test]
    fn every_assessed_domain_shows_its_verdict_and_the_engines_reason() {
        let html = render(loaded());
        for expected in [
            "Accessibility",
            "Performance",
            "Privacy",
            "Reliability",
            "Surface Security",
            "Visual Quality",
            "checks was evaluated (3 skipped or unavailable).",
            "Evidence acquisition failed (http); nothing was established about this domain.",
            "2 critical/high and 1 medium finding(s) observed.",
        ] {
            assert!(html.contains(expected), "missing {expected:?}: {html}");
        }
        for slug in [
            "verdict-pass",
            "verdict-fail",
            "verdict-insufficient-evidence",
            "verdict-not-evaluated",
            "verdict-execution-error",
            "verdict-not-applicable",
        ] {
            assert!(html.contains(slug), "missing {slug}: {html}");
        }
    }

    #[test]
    fn an_unevaluated_domain_is_never_dressed_as_a_pass() {
        let html = render(loaded());
        // The accessibility row carries the not-evaluated marker and no pass marker.
        let row = html
            .split("<tr")
            .find(|row| row.contains(">Accessibility<"))
            .expect("the accessibility row");
        assert!(row.contains("verdict-not-evaluated"), "{row}");
        assert!(!row.contains("verdict-pass"), "{row}");
    }

    #[test]
    fn there_is_no_score() {
        let html = render(loaded());
        let lower = html.to_lowercase();
        assert!(lower.contains("there is no score"), "{html}");
        assert!(
            !lower.contains("/100") && !lower.contains("grade"),
            "{html}"
        );
    }

    #[test]
    fn accessibility_carries_the_not_a_compliance_claim_caveat() {
        let html = render(loaded());
        assert!(
            html.contains("cannot prove conformance with WCAG or the European Accessibility Act"),
            "{html}"
        );
        assert_eq!(
            html.matches("cannot prove conformance").count(),
            1,
            "only on that domain"
        );
    }

    #[test]
    fn the_screen_counts_domains_by_verdict_and_explains_every_verdict() {
        let counts = match loaded() {
            OverviewState::Loaded(overview) => {
                verdict_counts(&overview.run.verdicts.expect("verdicts").domains)
            }
            _ => unreachable!("the fixture is loaded"),
        };
        assert_eq!(
            counts,
            vec![
                (DomainVerdict::Pass, 1),
                (DomainVerdict::Fail, 1),
                (DomainVerdict::InsufficientEvidence, 1),
                (DomainVerdict::NotEvaluated, 1),
                (DomainVerdict::ExecutionError, 1),
                (DomainVerdict::NotApplicable, 1),
            ],
            "verdicts that do not occur are not listed"
        );
        let html = render(loaded());
        for verdict in EXPLAINED {
            assert!(html.contains(verdict_meaning(verdict)), "{verdict:?}");
        }
    }

    #[test]
    fn the_meanings_are_distinct_and_the_gaps_are_not_called_passes() {
        let meanings: std::collections::BTreeSet<_> = EXPLAINED.map(verdict_meaning).into();
        assert_eq!(meanings.len(), EXPLAINED.len());
        assert!(verdict_meaning(DomainVerdict::NotEvaluated).contains("not a pass"));
        assert!(verdict_meaning(DomainVerdict::ExecutionError).contains("fault in the audit"));
    }

    #[test]
    fn a_run_without_verdicts_shows_none_and_a_product_never_audited_shows_nothing_green() {
        let html = render(OverviewState::Loaded(Box::new(fixture(None, false))));
        assert!(
            html.contains("No domain verdicts were recorded for this run."),
            "{html}"
        );
        assert!(!html.contains("verdict-"), "{html}");
        let html = render(OverviewState::NeverAudited);
        assert!(
            html.contains("Not audited") && !html.contains("verdict-"),
            "{html}"
        );
        let html = render(OverviewState::Unavailable("gone".to_owned()));
        assert!(
            html.contains("gone") && !html.contains("verdict-"),
            "{html}"
        );
    }
}
