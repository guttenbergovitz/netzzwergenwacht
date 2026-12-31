//! Shared components of the `NetzZwergenWacht` Workbench.
//!
//! This crate is the part of the Workbench that every host shares: desktop now, a browser build
//! later. It depends on `nzw-contracts` and Dioxus only. It never links the engine, reads the
//! filesystem or starts a process, so it compiles for `wasm32`; a host supplies those
//! capabilities and hands the components plain data. Components show what the engine says and
//! decide nothing about it.

pub mod audit;
pub mod brigade;
pub mod charts;
pub mod code;
pub mod components;
pub mod dashboard;
pub mod domains;
pub mod evidence;
pub mod export;
pub mod findings;
pub mod history;
pub mod hypotheses;
pub mod icons;
pub mod nav;
pub mod overview;
pub mod palette;
pub mod resources;
pub mod theme;
pub mod tools;

#[cfg(test)]
mod testing;

use dioxus::prelude::*;
use nzw_contracts::brigade::BrigadeView;
use nzw_contracts::export::ExportRequest;
use nzw_contracts::filter::FindingFilter;
use nzw_contracts::verdict::DomainVerdict;
use nzw_contracts::workbench::{RunRef, RunRequest};

pub use crate::audit::{AuditProgress, AuditWorkbench};
pub use crate::brigade::BrigadeScreen;
pub use crate::dashboard::{Dashboard, SummaryState, TrendState};
pub use crate::domains::QualityDomains;
pub use crate::evidence::EvidenceExplorer;
pub use crate::export::{ExportControl, ExportState};
pub use crate::findings::{FindingsData, FindingsExplorer, FindingsState};
pub use crate::history::{
    AuditHistory, ComparisonState, HistoryModel, HistoryState, OpenedState, VerifyState,
};
pub use crate::hypotheses::{HypothesesBoard, InvestigationState, InvestigationWorkbench};
pub use crate::overview::{OverviewState, ProductOverview};
pub use crate::tools::{ToolsScreen, ToolsState};

use crate::components::{Tabs, ThemeSwitch};
use crate::icons::{Icon, IconName};
use crate::theme::ThemeChoice;

/// The words an operator reads for a verdict. Colour is never the only signal, so every badge
/// carries this text.
#[must_use]
pub const fn verdict_label(verdict: DomainVerdict) -> &'static str {
    verdict.label()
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

/// The line icon drawn beside a verdict. It repeats the words, never replaces them.
#[must_use]
pub const fn verdict_icon(verdict: DomainVerdict) -> IconName {
    match verdict {
        DomainVerdict::Pass => IconName::CircleCheck,
        DomainVerdict::Fail => IconName::CircleX,
        DomainVerdict::InsufficientEvidence => IconName::CircleHelp,
        DomainVerdict::NotEvaluated => IconName::CircleDashed,
        DomainVerdict::ExecutionError => IconName::OctagonAlert,
        DomainVerdict::NotApplicable => IconName::Minus,
        DomainVerdict::Waived => IconName::EyeOff,
    }
}

/// A domain verdict, always with its words.
#[component]
pub fn VerdictBadge(verdict: DomainVerdict) -> Element {
    rsx! {
        span {
            class: "verdict verdict-{verdict_slug(verdict)} nzw-with-icon",
            "data-verdict": "{verdict_slug(verdict)}",
            Icon { name: verdict_icon(verdict) }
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
    /// Where the shown run hurts and where to start.
    Dashboard,
    /// What is known about the product.
    Overview,
    /// How each quality domain fared, and why.
    Domains,
    /// What the audit found, finding by finding.
    Findings,
    /// The observations behind the findings, level by level.
    Evidence,
    /// The runs the store holds, and the comparison of two.
    History,
    /// Start an audit and follow it.
    Audit,
    /// Launch and review advisory agentic investigations.
    Investigate,
    /// Which instruments can be used on this machine.
    Tools,
    /// Die Zwergenbrigade: who checks what.
    Brigade,
}

impl WorkbenchView {
    /// Every screen, in navigation order.
    pub const ALL: [Self; 10] = [
        Self::Dashboard,
        Self::Overview,
        Self::Domains,
        Self::Findings,
        Self::Evidence,
        Self::History,
        Self::Audit,
        Self::Investigate,
        Self::Tools,
        Self::Brigade,
    ];

    /// The place of the screen in the navigation.
    #[must_use]
    pub fn position(view: Self) -> usize {
        Self::ALL.iter().position(|v| *v == view).unwrap_or(0)
    }

    /// The words in the navigation.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Overview => "Overview",
            Self::Domains => "Domains",
            Self::Findings => "Findings",
            Self::Evidence => "Evidence",
            Self::History => "History",
            Self::Audit => "Audit",
            Self::Investigate => "Investigate",
            Self::Tools => "Tools",
            Self::Brigade => "Brigade",
        }
    }

    /// The line icon beside the words in the navigation.
    #[must_use]
    pub const fn icon(self) -> IconName {
        match self {
            Self::Dashboard => IconName::ChartColumn,
            Self::Overview => IconName::LayoutDashboard,
            Self::Domains => IconName::ShieldCheck,
            Self::Findings => IconName::ListFilter,
            Self::Evidence => IconName::Microscope,
            Self::History => IconName::History,
            Self::Audit => IconName::Play,
            Self::Investigate => IconName::FileSearch,
            Self::Tools => IconName::Wrench,
            Self::Brigade => IconName::Users,
        }
    }
}

/// The Workbench shell: the colour switch, the navigation and the current screen. The host
/// supplies what the overview shows.
#[component]
pub fn Shell(
    overview: OverviewState,
    findings: FindingsState,
    tools: ToolsState,
    brigade: BrigadeView,
    trend: TrendState,
    summary: SummaryState,
    history: HistoryModel,
    audit: AuditProgress,
    investigation: InvestigationState,
    #[props(default)] credential_source: Option<String>,
    #[props(default)] on_save_session_key: Option<EventHandler<String>>,
    #[props(default)] on_clear_session_key: Option<EventHandler<()>>,
    on_investigate: EventHandler<nzw_contracts::hypothesis::InvestigationLaunchRequest>,
    onstart: EventHandler<RunRequest>,
    oncancel: EventHandler<()>,
    onrecheck: EventHandler<()>,
    onopen: EventHandler<RunRef>,
    oncompare: EventHandler<(RunRef, RunRef)>,
    #[props(default)] onverify: Option<EventHandler<String>>,
    onchoose: EventHandler<RunRef>,
    onlatest: EventHandler<()>,
    export: ExportState,
    onexport: EventHandler<ExportRequest>,
) -> Element {
    let mut choice = use_signal(ThemeChoice::default);
    let mut active = use_signal(|| 0_usize);
    // The filter the Findings screen opens with when a tile or bar of the dashboard was chosen.
    let mut start = use_signal(FindingFilter::default);
    let view = WorkbenchView::ALL
        .get(active())
        .copied()
        .unwrap_or(WorkbenchView::Dashboard);
    rsx! {
        div { class: "nzw-root", "data-theme": choice().attribute(),
            style { dangerous_inner_html: theme::stylesheet() }
            header { class: "nzw-appbar",
                h1 { class: "nzw-brand",
                    "NetzZwergenWacht"
                    span { class: "nzw-brand-sub", "Workbench" }
                }
                Tabs {
                    label: "Views".to_owned(),
                    tabs: WorkbenchView::ALL.iter().map(|v| v.label().to_owned()).collect::<Vec<_>>(),
                    icons: WorkbenchView::ALL.iter().map(|v| v.icon()).collect::<Vec<_>>(),
                    active: active(),
                    onselect: move |index| {
                        // A tab chosen by hand opens its screen as it is, with no filter carried over.
                        start.set(FindingFilter::default());
                        active.set(index);
                    },
                }
                ThemeSwitch { choice: choice(), onchange: move |next| choice.set(next) }
            }
            main { class: "nzw-page",
                match view {
                    WorkbenchView::Dashboard => rsx! {
                        Dashboard {
                            state: findings,
                            onlatest,
                            trend,
                            summary,
                            onchoose,
                            onopen: move |filter| {
                                start.set(filter);
                                active.set(WorkbenchView::position(WorkbenchView::Findings));
                            },
                        }
                    },
                    WorkbenchView::Overview => rsx! { ProductOverview { state: overview } },
                    WorkbenchView::Domains => rsx! { QualityDomains { state: overview } },
                    WorkbenchView::Findings => rsx! { FindingsExplorer { state: findings, onlatest, export, onexport, start: start() } },
                    WorkbenchView::Evidence => rsx! { EvidenceExplorer { state: findings, onlatest } },
                    WorkbenchView::Tools => rsx! { ToolsScreen { state: tools, onrecheck } },
                    WorkbenchView::Brigade => rsx! { BrigadeScreen { brigade: brigade.clone(), findings } },
                    WorkbenchView::History => rsx! { AuditHistory { model: history, onopen, oncompare, onchoose, onverify } },
                    WorkbenchView::Audit => rsx! {
                        AuditWorkbench { progress: audit, onstart, oncancel }
                    },
                    WorkbenchView::Investigate => rsx! {
                        InvestigationWorkbench {
                            state: investigation,
                            credential_source,
                            on_save_session_key,
                            on_clear_session_key,
                            on_launch: on_investigate,
                        }
                    },
                }
            }
            footer { class: "nzw-footer", "{brigade.name}  ·  {brigade.motto}" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_brigade() -> BrigadeView {
        BrigadeView {
            name: "Die Zwergenbrigade".to_owned(),
            motto: "Kleine Zwerge. Große Sorgfalt.".to_owned(),
            dwarfs: Vec::new(),
        }
    }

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
    fn the_shell_of_an_unaudited_product_opens_on_the_dashboard_and_says_so() {
        fn shell() -> Element {
            rsx! {
                Shell {
                    overview: OverviewState::NeverAudited,
                    findings: FindingsState::NoRun,
                    tools: ToolsState::Loading,
                    brigade: test_brigade(),
                    trend: TrendState::Loading,
                    summary: SummaryState::Loading,
                    history: HistoryModel::loading(),
                    audit: AuditProgress::new(),
                    investigation: InvestigationState::Idle,
                    on_investigate: |_| {},
                    onstart: |_| {},
                    oncancel: |()| {},
                    onrecheck: |()| {},
                    onopen: |_| {},
                    oncompare: |_| {},
                    onchoose: |_| {},
                    onlatest: |()| {},
                    export: ExportState::Idle,
                    onexport: |_| {},
                }
            }
        }
        let html = render(shell);
        assert!(
            html.contains("Nothing was audited yet"),
            "an unaudited product is not shown as healthy"
        );
        assert!(
            !html.contains("class=\"nzw-tile\""),
            "no domain is drawn without a run"
        );
        assert!(html.contains("role=\"tablist\""));
        assert!(html.contains(">Dashboard<") && html.contains(">Overview<"));
        assert!(
            html.starts_with("<div class=\"nzw-root\"><style>"),
            "no theme override by default"
        );
        assert!(html.contains("@font-face"), "the fonts are embedded");
        assert!(
            html.contains("<footer class=\"nzw-footer\">Die Zwergenbrigade  ·  Kleine Zwerge. Große Sorgfalt.</footer>"),
            "the brigade and its motto close every screen: {html}"
        );
        assert_eq!(
            html.matches("class=\"nzw-icon\"").count(),
            WorkbenchView::ALL.len() + 3,
            "a tab icon each and the theme switch"
        );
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
    fn every_verdict_has_an_icon_of_its_own() {
        let icons: std::collections::BTreeSet<_> =
            ALL.into_iter().map(|v| verdict_icon(v).shapes()).collect();
        assert_eq!(icons.len(), ALL.len());
    }

    #[test]
    fn the_dashboard_comes_first_and_every_screen_has_a_place() {
        assert_eq!(WorkbenchView::ALL[0], WorkbenchView::Dashboard);
        for (index, view) in WorkbenchView::ALL.into_iter().enumerate() {
            assert_eq!(WorkbenchView::position(view), index);
        }
    }

    #[test]
    fn the_navigation_lists_every_screen_once() {
        let labels: Vec<_> = WorkbenchView::ALL.iter().map(|v| v.label()).collect();
        assert_eq!(
            labels,
            [
                "Dashboard",
                "Overview",
                "Domains",
                "Findings",
                "Evidence",
                "History",
                "Audit",
                "Investigate",
                "Tools",
                "Brigade"
            ]
        );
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
