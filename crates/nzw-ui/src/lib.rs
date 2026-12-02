//! Shared components of the `NetzZwergenWacht` Workbench.
//!
//! This crate is the part of the Workbench that every host shares: desktop now, a browser build
//! later. It depends on `nzw-contracts` and Dioxus only. It never links the engine, reads the
//! filesystem or starts a process, so it compiles for `wasm32`; a host supplies those
//! capabilities. Components show what the engine says and decide nothing about it.

pub mod palette;

use dioxus::prelude::*;
use nzw_contracts::verdict::DomainVerdict;

/// The words an operator reads for a verdict. Colour is never the only signal, so every badge
/// carries this text.
#[must_use]
pub const fn verdict_label(verdict: DomainVerdict) -> &'static str {
    match verdict {
        DomainVerdict::Pass => "Passed",
        DomainVerdict::Fail => "Failed",
        DomainVerdict::InsufficientEvidence => "Insufficient evidence",
        DomainVerdict::NotEvaluated => "Not evaluated",
        DomainVerdict::ExecutionError => "Execution error",
        DomainVerdict::NotApplicable => "Not applicable",
        DomainVerdict::Waived => "Waived",
    }
}

/// A stable, style-friendly name for a verdict, used as a CSS class suffix.
#[must_use]
pub const fn verdict_slug(verdict: DomainVerdict) -> &'static str {
    match verdict {
        DomainVerdict::Pass => "pass",
        DomainVerdict::Fail => "fail",
        DomainVerdict::InsufficientEvidence => "insufficient-evidence",
        DomainVerdict::NotEvaluated => "not-evaluated",
        DomainVerdict::ExecutionError => "execution-error",
        DomainVerdict::NotApplicable => "not-applicable",
        DomainVerdict::Waived => "waived",
    }
}

/// A domain verdict, always with its words.
#[component]
pub fn VerdictBadge(verdict: DomainVerdict) -> Element {
    rsx! {
        span {
            class: "verdict verdict-{verdict_slug(verdict)}",
            "data-verdict": "{verdict_slug(verdict)}",
            "{verdict_label(verdict)}"
        }
    }
}

/// The verdicts an audit can give a domain, in the order the Workbench explains them.
const LEGEND: [DomainVerdict; 5] = [
    DomainVerdict::Pass,
    DomainVerdict::Fail,
    DomainVerdict::InsufficientEvidence,
    DomainVerdict::NotEvaluated,
    DomainVerdict::ExecutionError,
];

/// The Workbench shell. No audit is loaded yet, and an unaudited product is never shown as
/// healthy.
#[component]
pub fn App() -> Element {
    rsx! {
        main {
            h1 { "NetzZwergenWacht Workbench" }
            p { "No audit has been run. Nothing is known about this product yet." }
            h2 { "How to read a verdict" }
            ul {
                for verdict in LEGEND {
                    li { key: "{verdict_slug(verdict)}", VerdictBadge { verdict } }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(app: fn() -> Element) -> String {
        let mut dom = VirtualDom::new(app);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    const ALL: [DomainVerdict; 7] = [
        DomainVerdict::Pass,
        DomainVerdict::Fail,
        DomainVerdict::InsufficientEvidence,
        DomainVerdict::NotEvaluated,
        DomainVerdict::ExecutionError,
        DomainVerdict::NotApplicable,
        DomainVerdict::Waived,
    ];

    #[test]
    fn every_verdict_has_its_own_words_and_slug() {
        let labels: std::collections::BTreeSet<_> = ALL.into_iter().map(verdict_label).collect();
        let slugs: std::collections::BTreeSet<_> = ALL.into_iter().map(verdict_slug).collect();
        assert_eq!(labels.len(), ALL.len());
        assert_eq!(slugs.len(), ALL.len());
    }

    #[test]
    fn the_shell_says_nothing_has_been_audited() {
        let html = render(App);
        assert!(html.contains("No audit has been run"), "{html}");
    }

    #[test]
    fn the_shell_explains_every_verdict_in_words() {
        let html = render(App);
        for verdict in LEGEND {
            assert!(
                html.contains(verdict_label(verdict)),
                "{} is explained: {html}",
                verdict_label(verdict)
            );
        }
    }

    #[test]
    fn a_badge_carries_its_verdict_in_text_and_in_a_data_attribute() {
        fn badge() -> Element {
            rsx! { VerdictBadge { verdict: DomainVerdict::ExecutionError } }
        }
        let html = render(badge);
        assert!(html.contains("Execution error"), "{html}");
        assert!(html.contains("data-verdict=\"execution-error\""), "{html}");
    }
}
