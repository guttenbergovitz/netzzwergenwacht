//! Shared components of the `NetzZwergenWacht` Workbench.
//!
//! This crate is the part of the Workbench that every host shares: desktop now, a browser build
//! later. It depends on `nzw-contracts` and Dioxus only. It never links the engine, reads the
//! filesystem or starts a process, so it compiles for `wasm32`; a host supplies those
//! capabilities and hands the components plain data. Components show what the engine says and
//! decide nothing about it.

pub mod audit;
pub mod components;
pub mod domains;
pub mod nav;
pub mod overview;
pub mod palette;
pub mod theme;

#[cfg(test)]
mod testing;

use dioxus::prelude::*;
use nzw_contracts::verdict::DomainVerdict;
use nzw_contracts::workbench::RunRequest;

pub use crate::audit::{AuditProgress, AuditWorkbench};
pub use crate::domains::QualityDomains;
pub use crate::overview::{OverviewState, ProductOverview};

use crate::components::{Tabs, ThemeSwitch};
use crate::theme::ThemeChoice;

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
pub(crate) const LEGEND: [DomainVerdict; 5] = [
    DomainVerdict::Pass,
    DomainVerdict::Fail,
    DomainVerdict::InsufficientEvidence,
    DomainVerdict::NotEvaluated,
    DomainVerdict::ExecutionError,
];

/// The screens of the Workbench.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkbenchView {
    /// What is known about the product.
    Overview,
    /// How each quality domain fared, and why.
    Domains,
    /// Start an audit and follow it.
    Audit,
}

impl WorkbenchView {
    /// Every screen, in navigation order.
    pub const ALL: [Self; 3] = [Self::Overview, Self::Domains, Self::Audit];

    /// The words in the navigation.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Domains => "Domains",
            Self::Audit => "Audit",
        }
    }
}

/// The Workbench shell: the colour switch, the navigation and the current screen. The host
/// supplies what the overview shows.
#[component]
pub fn Shell(
    overview: OverviewState,
    audit: AuditProgress,
    onstart: EventHandler<RunRequest>,
    oncancel: EventHandler<()>,
) -> Element {
    let mut choice = use_signal(ThemeChoice::default);
    let mut active = use_signal(|| 0_usize);
    let view = WorkbenchView::ALL
        .get(active())
        .copied()
        .unwrap_or(WorkbenchView::Overview);
    rsx! {
        div { class: "nzw-root", "data-theme": choice().attribute(),
            style { dangerous_inner_html: theme::stylesheet() }
            main {
                h1 { "NetzZwergenWacht Workbench" }
                ThemeSwitch { choice: choice(), onchange: move |next| choice.set(next) }
                Tabs {
                    label: "Views".to_owned(),
                    tabs: WorkbenchView::ALL.iter().map(|v| v.label().to_owned()).collect::<Vec<_>>(),
                    active: active(),
                    onselect: move |index| active.set(index),
                }
                match view {
                    WorkbenchView::Overview => rsx! { ProductOverview { state: overview } },
                    WorkbenchView::Domains => rsx! { QualityDomains { state: overview } },
                    WorkbenchView::Audit => rsx! {
                        AuditWorkbench { progress: audit, onstart, oncancel }
                    },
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
    fn the_shell_of_an_unaudited_product_says_so_and_offers_the_overview() {
        fn shell() -> Element {
            rsx! {
                Shell {
                    overview: OverviewState::NeverAudited,
                    audit: AuditProgress::new(),
                    onstart: |_| {},
                    oncancel: |()| {},
                }
            }
        }
        let html = render(shell);
        assert!(
            html.contains("Not audited"),
            "an unaudited product is not shown as healthy"
        );
        assert!(html.contains("role=\"tablist\"") && html.contains(">Overview<"));
        assert!(
            html.starts_with("<div class=\"nzw-root\"><style>"),
            "no theme override by default"
        );
        assert!(html.contains("@font-face"), "the font is embedded");
        assert!(
            html.contains("--nzw-page:#232326;") && html.contains("--nzw-page:#f5f3f0;"),
            "both variants are defined"
        );
        assert!(
            !html.contains("&gt;") && !html.contains("&amp;"),
            "the CSS is not escaped"
        );
    }

    #[test]
    fn the_navigation_lists_every_screen_once() {
        let labels: Vec<_> = WorkbenchView::ALL.iter().map(|v| v.label()).collect();
        assert_eq!(labels, ["Overview", "Domains", "Audit"]);
    }

    #[test]
    fn an_explicit_choice_is_written_to_the_root() {
        fn dark() -> Element {
            rsx! { div { class: "nzw-root", "data-theme": ThemeChoice::Dark.attribute() } }
        }
        fn system() -> Element {
            rsx! { div { class: "nzw-root", "data-theme": ThemeChoice::System.attribute() } }
        }
        assert!(render(dark).contains("data-theme=\"dark\""));
        assert!(!render(system).contains("data-theme"));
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
