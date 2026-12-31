//! The Findings Explorer: what a run found, how to narrow it and where to look next.
//!
//! The explorer lists the findings the engine recorded for one run. It filters, orders and
//! groups them for reading and decides nothing about them: severity, confidence and domain are
//! the engine's, shown as stored. The order comes from an explicit policy ([`ORDER_POLICY`])
//! that the screen prints, so an operator can see why one finding sits above another.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use dioxus::prelude::*;
use nzw_contracts::export::ExportRequest;
pub use nzw_contracts::filter::{FindingFilter, WaiverFilter};
use nzw_contracts::finding::{Confidence, Severity};
use nzw_contracts::theme::{THEME_ORDER_POLICY, Theme, theme_tallies};
use nzw_contracts::verdict::QualityDomain;
use nzw_contracts::workbench::{FindingView, RunRef, RunSummaryView};

use crate::code::CodeWindow;
use crate::components::{Button, Lead, Panel, Select, SelectList, TextInput};
use crate::export::{ExportControl, ExportState};
use crate::icons::{Icon, IconName};
use crate::overview::{format_utc, severity_label};

/// A rule raised on at least this many pages is a systemic issue: one cause to fix, not many.
pub const SYSTEMIC_MIN_PAGES: usize = 2;

/// How findings are ordered, most important rule first. The screen shows these lines verbatim.
pub const ORDER_POLICY: [&str; 6] = [
    "Severity, most severe first.",
    "Confidence, most certain first.",
    "Pages affected by the same rule, most first.",
    "Rule identifier, alphabetical.",
    "Page URL, alphabetical.",
    "Position on the page.",
];

/// The most findings the explorer asks the service for. A run with more is shown cut, and the
/// screen says so.
pub const EXPLORER_LIMIT: usize = nzw_contracts::export::EXPORT_FINDINGS;

/// What the explorer has to show right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingsState {
    /// The evidence store is being read.
    Loading,
    /// The evidence store could not be read. Nothing is claimed about the product.
    Unavailable(String),
    /// Nothing was ever recorded.
    NoRun,
    /// The findings of the latest run.
    Loaded(Box<FindingsData>),
}

/// The findings of one run.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent facts about what was read, not a state machine"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingsData {
    /// The run the findings belong to.
    pub run: RunRef,
    /// What the store recorded about the run, when it could be read. The Evidence Explorer shows
    /// it as provenance.
    pub run_summary: Option<RunSummaryView>,
    /// Every finding read, in no particular order.
    pub findings: Vec<FindingView>,
    /// Whether the run has more findings than were read.
    pub truncated: bool,
    /// How many findings active waivers suppressed in this run, when a policy was evaluated.
    pub waived_findings: Option<usize>,
    /// Whether the run recorded which findings the waivers suppressed. When it did not, a
    /// finding without a waiver is not known to be unwaived.
    pub waivers_recorded: bool,
    /// The verdicts the run was recorded with. `None` when it was recorded without them; they
    /// are never computed afterwards.
    pub verdicts: Option<nzw_contracts::workbench::VerdictsView>,
    /// How much of the application the run covered, when the run could be read.
    pub coverage: Option<nzw_contracts::workbench::CoverageView>,
    /// Whether this is the latest recorded run. The screens say so when it is not, so an older
    /// run is never mistaken for the current state of the product.
    pub is_latest: bool,
    /// The subresources the run recorded, in URL order. The Evidence Explorer shows them.
    pub resources: Vec<nzw_contracts::workbench::ResourceView>,
    /// Whether the run has more subresources than were read.
    pub resources_truncated: bool,
}

/// The identity of a finding within its run: the page and the position on that page. It does
/// not change when the run is read again or the list is filtered.
#[must_use]
pub fn finding_id(finding: &FindingView) -> String {
    format!("{}#{}", finding.page_url, finding.finding_index)
}

/// How many distinct pages each rule was raised on, over every finding of the run.
#[must_use]
pub fn pages_per_rule(findings: &[FindingView]) -> BTreeMap<&str, usize> {
    let mut pages: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for finding in findings {
        pages
            .entry(finding.rule_id.as_str())
            .or_default()
            .insert(finding.page_url.as_str());
    }
    pages
        .into_iter()
        .map(|(rule, set)| (rule, set.len()))
        .collect()
}

/// The findings the filter admits, in the order of [`ORDER_POLICY`].
#[must_use]
pub fn ordered<'a>(findings: &'a [FindingView], filter: &FindingFilter) -> Vec<&'a FindingView> {
    let pages = pages_per_rule(findings);
    let mut visible: Vec<&FindingView> = findings.iter().filter(|f| filter.admits(f)).collect();
    visible.sort_by_key(|f| {
        (
            Reverse(f.severity),
            Reverse(f.confidence),
            Reverse(pages.get(f.rule_id.as_str()).copied().unwrap_or(0)),
            f.rule_id.as_str(),
            f.page_url.as_str(),
            f.finding_index,
        )
    });
    visible
}

/// The other findings raised by the same rule, one per page or more, by page.
#[must_use]
pub fn same_rule<'a>(findings: &'a [FindingView], of: &FindingView) -> Vec<&'a FindingView> {
    let mut related: Vec<&FindingView> = findings
        .iter()
        .filter(|f| f.rule_id == of.rule_id && finding_id(f) != finding_id(of))
        .collect();
    related.sort_by_key(|f| (f.page_url.as_str(), f.finding_index));
    related
}

/// The other findings raised on the same page, most severe first.
#[must_use]
pub fn same_page<'a>(findings: &'a [FindingView], of: &FindingView) -> Vec<&'a FindingView> {
    let mut related: Vec<&FindingView> = findings
        .iter()
        .filter(|f| f.page_url == of.page_url && f.finding_index != of.finding_index)
        .collect();
    related.sort_by_key(|f| (Reverse(f.severity), f.rule_id.as_str(), f.finding_index));
    related
}

/// The words for a confidence.
#[must_use]
pub const fn confidence_label(confidence: Confidence) -> &'static str {
    confidence.label()
}

/// The position of a chosen value in a drop-down whose first option applies no restriction.
fn option_index<T: PartialEq>(options: &[T], chosen: Option<T>) -> usize {
    chosen
        .and_then(|value| options.iter().position(|o| *o == value))
        .map_or(0, |index| index + 1)
}

const SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

fn severity_options() -> Vec<String> {
    std::iter::once("All severities".to_owned())
        .chain(SEVERITIES.into_iter().map(|s| severity_label(s).to_owned()))
        .collect()
}

fn domain_options() -> Vec<String> {
    std::iter::once("All domains".to_owned())
        .chain(QualityDomain::ALL.into_iter().map(|d| d.label().to_owned()))
        .collect()
}

/// The marker that leads a line of the list: the words for the severity, so colour is never the
/// only signal.
fn lead(finding: &FindingView) -> Lead {
    Lead {
        text: severity_label(finding.severity).to_owned(),
        tone: match finding.severity {
            Severity::Critical => "lead-critical",
            Severity::High => "lead-high",
            Severity::Medium => "lead-medium",
            Severity::Low => "lead-low",
            Severity::Info => "lead-info",
        },
    }
}

/// A line of the list after its severity marker: the rule, the page and what is special about it.
fn list_item(finding: &FindingView, pages: usize) -> String {
    let systemic = if pages >= SYSTEMIC_MIN_PAGES {
        format!("  [systemic: {pages} pages]")
    } else {
        String::new()
    };
    let lifecycle = finding
        .lifecycle_state
        .map_or_else(String::new, |state| format!("  [{}]", state.badge()));
    let waived = if finding.waiver.is_some() {
        "  [waived]"
    } else {
        ""
    };
    format!(
        "{}  {}{systemic}{lifecycle}{waived}",
        finding.rule_id, finding.page_url
    )
}

/// When a waiver ends, in words. A moment before 1970 or after the year 9999 is not a date an
/// operator set, so it is said rather than formatted.
fn waiver_end(unix_secs: i64) -> String {
    const YEAR_9999_END: i64 = 253_402_300_799;
    match u64::try_from(unix_secs) {
        Ok(secs) if unix_secs <= YEAR_9999_END => format_utc(secs),
        Ok(_) => "after the year 9999".to_owned(),
        Err(_) => "at a time before 1970".to_owned(),
    }
}

/// A button that brings the screens back to the latest run.
pub(crate) fn latest_button(onlatest: EventHandler<()>) -> Element {
    rsx! {
        Button {
            label: "Show the latest run".to_owned(),
            icon: IconName::History,
            onclick: move |()| onlatest.call(()),
        }
    }
}

/// Says when the screen shows a run that is not the latest, and offers the way back.
pub(crate) fn run_notice(data: &FindingsData, onlatest: EventHandler<()>) -> Element {
    if data.is_latest {
        return rsx! {};
    }
    rsx! {
        p { class: "nzw-notice",
            "This is not the latest run. It shows the product as it was when this run was recorded."
        }
        {latest_button(onlatest)}
    }
}

/// The themes of the findings the other filters let through, with a button each that narrows the
/// list to that theme. Nothing is hidden: the findings of a theme stay reachable, and a theme with
/// none is not listed.
fn themes_panel(
    findings: &[&FindingView],
    active: Option<Theme>,
    ontheme: EventHandler<Option<Theme>>,
) -> Element {
    let tallies = theme_tallies(findings.iter().copied());
    if tallies.is_empty() {
        return rsx! {};
    }
    rsx! {
        Panel { title: "Themes".to_owned(),
            p { "Findings with one cause are grouped. Select a theme to list its findings." }
            if active.is_some() {
                Button {
                    label: "All themes".to_owned(),
                    icon: IconName::Layers,
                    onclick: move |()| ontheme.call(None),
                }
            }
            table { class: "nzw-table",
                thead {
                    tr {
                        th { scope: "col", "Theme" }
                        th { scope: "col", "Findings" }
                        th { scope: "col", "Pages" }
                        th { scope: "col", "Worst" }
                    }
                }
                tbody {
                    for tally in tallies {
                        tr { key: "{tally.theme.label()}",
                            td {
                                button {
                                    class: "nzw-link",
                                    r#type: "button",
                                    "aria-pressed": "{active == Some(tally.theme)}",
                                    onclick: move |_| ontheme.call(Some(tally.theme)),
                                    "{tally.theme.label()}"
                                }
                            }
                            td { "{tally.findings}" }
                            td { "{tally.pages}" }
                            td { "{severity_label(tally.worst)}" }
                        }
                    }
                }
            }
            ol { class: "nzw-hint",
                for line in THEME_ORDER_POLICY {
                    li { key: "{line}", "{line}" }
                }
            }
        }
    }
}

/// What the screen says about waivers: how many findings they suppressed, and whether the run
/// says which.
fn waiver_notice(data: &FindingsData) -> Element {
    let Some(count) = data.waived_findings.filter(|count| *count > 0) else {
        return rsx! {};
    };
    let how = if data.waivers_recorded {
        "They are marked Waived in the list."
    } else {
        "This run did not record which findings, so none is marked in the list."
    };
    rsx! {
        p { class: "nzw-notice nzw-with-icon",
            Icon { name: IconName::EyeOff }
            "{count} finding(s) were suppressed by active waivers in this run. {how}"
        }
    }
}

/// The Findings Explorer.
#[component]
pub fn FindingsExplorer(
    state: FindingsState,
    onlatest: EventHandler<()>,
    #[props(default)] export: ExportState,
    #[props(default)] onexport: EventHandler<ExportRequest>,
    #[props(default)] start: FindingFilter,
) -> Element {
    match state {
        FindingsState::Loaded(data) => rsx! {
            Explorer { data: *data, onlatest, export, onexport, start }
        },
        FindingsState::Loading => rsx! {
            Panel { title: "Findings".to_owned(), p { "Reading the evidence store…" } }
        },
        FindingsState::Unavailable(reason) => rsx! {
            Panel { title: "Findings".to_owned(),
                p { class: "nzw-notice",
                    "The evidence store could not be read, so nothing is known about the findings: {reason}"
                }
                {latest_button(onlatest)}
            }
        },
        FindingsState::NoRun => rsx! {
            Panel { title: "Findings".to_owned(),
                p { "Nothing was audited yet, so there are no findings. Start an audit to create some." }
            }
        },
    }
}

#[component]
fn Explorer(
    data: FindingsData,
    onlatest: EventHandler<()>,
    export: ExportState,
    onexport: EventHandler<ExportRequest>,
    start: FindingFilter,
) -> Element {
    let mut severity = use_signal(|| option_index(&SEVERITIES, start.severity));
    let mut domain = use_signal(|| option_index(&QualityDomain::ALL, start.domain));
    let mut rule = use_signal(|| start.rule.clone());
    let mut url = use_signal(|| start.url.clone());
    let mut waiver = use_signal(|| {
        WaiverFilter::ALL
            .iter()
            .position(|w| *w == start.waiver)
            .unwrap_or(0)
    });
    let mut theme = use_signal(|| start.theme);
    let mut chosen = use_signal(|| None::<String>);

    let filter = FindingFilter {
        severity: severity()
            .checked_sub(1)
            .and_then(|i| SEVERITIES.get(i).copied()),
        domain: domain()
            .checked_sub(1)
            .and_then(|i| QualityDomain::ALL.get(i).copied()),
        theme: theme(),
        rule: rule(),
        url: url(),
        waiver: WaiverFilter::ALL.get(waiver()).copied().unwrap_or_default(),
    };
    let visible = ordered(&data.findings, &filter);
    let scope = FindingFilter {
        theme: None,
        ..filter.clone()
    };
    let in_scope: Vec<&FindingView> = data.findings.iter().filter(|f| scope.admits(f)).collect();
    let pages = pages_per_rule(&data.findings);
    let items: Vec<String> = visible
        .iter()
        .map(|f| list_item(f, pages.get(f.rule_id.as_str()).copied().unwrap_or(0)))
        .collect();
    let leads: Vec<Lead> = visible.iter().map(|f| lead(f)).collect();
    let selected = chosen()
        .and_then(|id| visible.iter().position(|f| finding_id(f) == id))
        .unwrap_or(0);
    let ids: Vec<String> = visible.iter().map(|f| finding_id(f)).collect();
    let has_waived = data.waivers_recorded && data.findings.iter().any(|f| f.waiver.is_some());
    let total = data.findings.len();
    let shown = visible.len();
    let current = visible.get(selected).copied();

    rsx! {
        Panel { title: "Findings".to_owned(),
            p {
                "Run "
                code { "{data.run.as_str()}" }
                ": {shown} of {total} findings shown."
            }
            if data.truncated {
                p { class: "nzw-notice",
                    "The run has more findings than the {EXPLORER_LIMIT} read. This list is not complete."
                }
            }
            {run_notice(&data, onlatest)}
            {waiver_notice(&data)}
            div { class: "nzw-filters",
                Select {
                    id: "filter-severity".to_owned(),
                    label: "Severity".to_owned(),
                    options: severity_options(),
                    selected: severity(),
                    onchange: move |index| severity.set(index),
                }
                Select {
                    id: "filter-domain".to_owned(),
                    label: "Domain".to_owned(),
                    options: domain_options(),
                    selected: domain(),
                    onchange: move |index| domain.set(index),
                }
                TextInput {
                    id: "filter-rule".to_owned(),
                    label: "Rule contains".to_owned(),
                    value: rule(),
                    oninput: move |text| rule.set(text),
                    placeholder: "sec.headers".to_owned(),
                }
                TextInput {
                    id: "filter-url".to_owned(),
                    label: "URL contains".to_owned(),
                    value: url(),
                    oninput: move |text| url.set(text),
                    placeholder: "/checkout".to_owned(),
                }
                if has_waived {
                    Select {
                        id: "filter-waiver".to_owned(),
                        label: "Waivers".to_owned(),
                        options: WaiverFilter::ALL.iter().map(|w| w.label().to_owned()).collect::<Vec<_>>(),
                        selected: waiver(),
                        onchange: move |index| waiver.set(index),
                    }
                }
            }
        }
        div { class: "nzw-split",
            div { class: "nzw-mono",
                if items.is_empty() {
                    p {
                        if filter.is_empty() {
                            "The run recorded no findings."
                        } else {
                            "No finding matches the filters."
                        }
                    }
                } else {
                    SelectList {
                        id: "findings-list".to_owned(),
                        label: "Findings".to_owned(),
                        items,
                        leads,
                        selected,
                        onselect: move |index: usize| chosen.set(ids.get(index).cloned()),
                        onactivate: |_| {},
                    }
                }
            }
            if let Some(finding) = current {
                Detail {
                    finding: finding.clone(),
                    pages: pages.get(finding.rule_id.as_str()).copied().unwrap_or(0),
                    same_rule: same_rule(&data.findings, finding).into_iter().cloned().collect::<Vec<_>>(),
                    same_page: same_page(&data.findings, finding).into_iter().cloned().collect::<Vec<_>>(),
                    onjump: move |id: String| {
                        severity.set(0);
                        domain.set(0);
                        rule.set(String::new());
                        url.set(String::new());
                        waiver.set(0);
                        theme.set(None);
                        chosen.set(Some(id));
                    },
                }
            }
        }
        div { class: "nzw-grid-2",
            {themes_panel(&in_scope, theme(), EventHandler::new(move |picked| theme.set(picked)))}
            div {
                ExportControl {
                    run: data.run.clone(),
                    filter: filter.clone(),
                    shown,
                    total,
                    state: export,
                    onexport,
                }
                Panel { title: "Order".to_owned(),
                    ol { class: "nzw-plain",
                        for line in ORDER_POLICY {
                            li { key: "{line}", "{line}" }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn Detail(
    finding: FindingView,
    pages: usize,
    same_rule: Vec<FindingView>,
    same_page: Vec<FindingView>,
    onjump: EventHandler<String>,
) -> Element {
    rsx! {
        Panel { title: "Finding".to_owned(),
            h3 { "{finding.title}" }
            dl { class: "nzw-facts",
                dt { "Severity" }
                dd { "{severity_label(finding.severity)}" }
                dt { "Confidence" }
                dd { "{confidence_label(finding.confidence)}" }
                dt { "Domain" }
                dd { "{finding.domain.label()}" }
                dt { "Specialist" }
                dd { "{finding.dwarf}" }
                dt { "Rule" }
                dd { code { "{finding.rule_id}" } }
                dt { "Page" }
                dd { code { "{finding.page_url}" } }
                dt { "Identity" }
                dd { code { "{finding_id(&finding)}" } }
                if let Some(status) = finding.lifecycle_state {
                    dt { "Lifecycle" }
                    dd { "{status.label()}" }
                }
            }
            if let Some(waiver) = finding.waiver.as_ref() {
                p { class: "nzw-notice nzw-with-icon",
                    Icon { name: IconName::EyeOff }
                    "Waived: {waiver.reason}. The waiver ends {waiver_end(waiver.expires_at_unix_secs)}."
                }
            }
            if !finding.summary.is_empty() {
                p { "{finding.summary}" }
            }
            if let Some(remediation) = finding.remediation.as_ref() {
                h3 { "Remediation" }
                p { "{remediation}" }
            }
            h3 { "Evidence" }
            if finding.evidence.is_empty() {
                p { "No evidence reference was recorded with this finding." }
            } else {
                ul { class: "nzw-plain",
                    for (index, item) in finding.evidence.iter().enumerate() {
                        li { key: "{index}",
                            code { "{item.source}" }
                            ": {item.detail}"
                            if let Some(excerpt) = item.excerpt.as_ref() {
                                CodeWindow { excerpt: excerpt.clone(), source: item.source.clone() }
                            }
                        }
                    }
                }
            }
            if pages >= SYSTEMIC_MIN_PAGES {
                h3 { class: "nzw-with-icon",
                    Icon { name: IconName::Layers }
                    "Systemic issue"
                }
                p { "This rule was raised on {pages} pages. Fix its cause once rather than page by page." }
            }
            {related("Same rule elsewhere", &same_rule, true, onjump)}
            {related("Other findings on this page", &same_page, false, onjump)}
        }
    }
}

fn related(
    title: &str,
    findings: &[FindingView],
    show_page: bool,
    onjump: EventHandler<String>,
) -> Element {
    if findings.is_empty() {
        return rsx! {};
    }
    let title = title.to_owned();
    rsx! {
        h3 { "{title}" }
        ul { class: "nzw-plain",
            for finding in findings.iter() {
                {
                    let id = finding_id(finding);
                    let text = if show_page {
                        finding.page_url.clone()
                    } else {
                        format!("{} {}", severity_label(finding.severity), finding.rule_id)
                    };
                    rsx! {
                        li { key: "{id}",
                            button {
                                class: "nzw-link nzw-with-icon nzw-mono",
                                r#type: "button",
                                onclick: move |_| onjump.call(id.clone()),
                                Icon { name: IconName::ArrowUpRight }
                                "{text}"
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(
        rule: &str,
        page: &str,
        index: usize,
        severity: Severity,
        confidence: Confidence,
        domain: QualityDomain,
    ) -> FindingView {
        FindingView {
            theme: nzw_contracts::theme::Theme::Other,
            page_url: page.to_owned(),
            finding_index: index,
            domain,
            rule_id: rule.to_owned(),
            dwarf: "SicherheitsZwerg".to_owned(),
            severity,
            confidence,
            title: format!("{rule} on {page}"),
            summary: "Observed in the response.".to_owned(),
            remediation: Some("Send the header.".to_owned()),
            evidence: Vec::new(),
            waiver: None,
            lifecycle_state: None,
        }
    }

    fn sample() -> Vec<FindingView> {
        use Confidence::{High, Low};
        use QualityDomain::{Accessibility, SurfaceSecurity};
        use Severity::{Critical, Medium};
        vec![
            finding(
                "a11y.alt",
                "https://x.test/a",
                0,
                Medium,
                High,
                Accessibility,
            ),
            finding(
                "sec.csp",
                "https://x.test/b",
                0,
                Critical,
                High,
                SurfaceSecurity,
            ),
            finding(
                "sec.csp",
                "https://x.test/a",
                1,
                Critical,
                High,
                SurfaceSecurity,
            ),
            finding(
                "sec.hsts",
                "https://x.test/a",
                2,
                Critical,
                Low,
                SurfaceSecurity,
            ),
        ]
    }

    fn render_with(state: FindingsState) -> String {
        fn app(state: FindingsState) -> Element {
            rsx! { FindingsExplorer { state, onlatest: |()| {} } }
        }
        let mut dom = VirtualDom::new_with_props(app, state);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    fn loaded(findings: Vec<FindingView>) -> FindingsState {
        FindingsState::Loaded(Box::new(FindingsData {
            run: RunRef("run-1".to_owned()),
            run_summary: None,
            findings,
            truncated: false,
            waived_findings: None,
            waivers_recorded: true,
            is_latest: true,
            verdicts: None,
            coverage: None,
            resources: Vec::new(),
            resources_truncated: false,
        }))
    }

    #[test]
    fn order_follows_the_published_policy() {
        let all = sample();
        let order: Vec<_> = ordered(&all, &FindingFilter::default())
            .into_iter()
            .map(finding_id)
            .collect();
        // Critical and certain first, the rule on two pages before nothing else; then the less
        // certain critical one; the medium finding last.
        assert_eq!(
            order,
            [
                "https://x.test/a#1",
                "https://x.test/b#0",
                "https://x.test/a#2",
                "https://x.test/a#0"
            ]
        );
        assert_eq!(ORDER_POLICY.len(), 6, "every sort key is explained");
    }

    #[test]
    fn filters_narrow_by_severity_domain_rule_and_url_ignoring_case() {
        let all = sample();
        let by = |filter: FindingFilter| ordered(&all, &filter).len();
        assert_eq!(by(FindingFilter::default()), 4);
        assert_eq!(
            by(FindingFilter {
                severity: Some(Severity::Medium),
                ..FindingFilter::default()
            }),
            1
        );
        assert_eq!(
            by(FindingFilter {
                domain: Some(QualityDomain::SurfaceSecurity),
                ..FindingFilter::default()
            }),
            3
        );
        assert_eq!(
            by(FindingFilter {
                rule: " SEC.CSP ".to_owned(),
                ..FindingFilter::default()
            }),
            2
        );
        assert_eq!(
            by(FindingFilter {
                url: "/B".to_owned(),
                ..FindingFilter::default()
            }),
            1
        );
        assert_eq!(
            by(FindingFilter {
                severity: Some(Severity::Medium),
                domain: Some(QualityDomain::SurfaceSecurity),
                ..FindingFilter::default()
            }),
            0,
            "filters combine"
        );
    }

    #[test]
    fn identity_is_the_page_and_position_and_survives_filtering() {
        let all = sample();
        let filter = FindingFilter {
            rule: "hsts".to_owned(),
            ..FindingFilter::default()
        };
        let ids: Vec<_> = ordered(&all, &filter).into_iter().map(finding_id).collect();
        assert_eq!(ids, ["https://x.test/a#2"]);
    }

    #[test]
    fn a_rule_on_several_pages_is_systemic_and_counted_over_the_whole_run() {
        let all = sample();
        let pages = pages_per_rule(&all);
        assert_eq!(pages.get("sec.csp"), Some(&2));
        assert_eq!(pages.get("sec.hsts"), Some(&1));
        let html = render_with(loaded(all));
        assert!(html.contains("[systemic: 2 pages]"), "{html}");
        assert!(html.contains("Systemic issue"), "{html}");
    }

    #[test]
    fn related_findings_exclude_the_finding_itself() {
        let all = sample();
        let first = &all[1];
        let rule: Vec<_> = same_rule(&all, first).into_iter().map(finding_id).collect();
        assert_eq!(rule, ["https://x.test/a#1"]);
        let page: Vec<_> = same_page(&all, &all[2])
            .into_iter()
            .map(finding_id)
            .collect();
        assert_eq!(page, ["https://x.test/a#2", "https://x.test/a#0"]);
    }

    #[test]
    fn the_first_finding_is_shown_with_its_words_and_the_policy_is_printed() {
        let html = render_with(loaded(sample()));
        assert!(html.contains("4 of 4 findings shown"), "{html}");
        assert!(html.contains("Critical"), "{html}");
        assert!(html.contains("Surface Security"), "{html}");
        assert!(html.contains("Severity, most severe first."), "{html}");
        assert!(html.contains("Same rule elsewhere"), "{html}");
        assert!(html.contains("for=\"filter-rule\""), "{html}");
    }

    #[test]
    fn evidence_with_an_excerpt_is_shown_in_a_code_window_and_evidence_without_one_is_not() {
        use nzw_contracts::workbench::{EvidenceView, ExcerptView};
        let mut all = sample();
        // The first finding in the list is the one shown in the detail pane.
        all[2].evidence = vec![
            EvidenceView {
                source: "http_headers".to_owned(),
                detail: "header=strict-transport-security".to_owned(),
                excerpt: Some(ExcerptView {
                    location: "https://x.test/b".to_owned(),
                    line: None,
                    column: None,
                    snippet: "server: nginx".to_owned(),
                    highlight: None,
                    label: None,
                    help: None,
                }),
            },
            EvidenceView {
                source: "http_status".to_owned(),
                detail: "status=200".to_owned(),
                excerpt: None,
            },
        ];
        let html = render_with(loaded(all));
        assert_eq!(html.matches("class=\"nzw-code\"").count(), 1, "{html}");
        assert!(html.contains("data-language=\"header\""), "{html}");
        assert!(html.contains("status=200"), "{html}");
    }

    #[test]
    fn missing_evidence_and_waivers_are_stated_not_implied() {
        let mut state = FindingsData {
            run: RunRef("run-1".to_owned()),
            run_summary: None,
            findings: sample(),
            truncated: true,
            waived_findings: Some(3),
            waivers_recorded: false,
            is_latest: true,
            verdicts: None,
            coverage: None,
            resources: Vec::new(),
            resources_truncated: false,
        };
        let html = render_with(FindingsState::Loaded(Box::new(state.clone())));
        assert!(
            html.contains("No evidence reference was recorded"),
            "{html}"
        );
        assert!(html.contains("3 finding(s) were suppressed"), "{html}");
        assert!(
            html.contains("did not record which findings, so none is marked"),
            "{html}"
        );
        assert!(
            !html.contains("filter-waiver"),
            "no waiver filter when the run does not say which findings: {html}"
        );
        assert!(html.contains("This list is not complete"), "{html}");
        state.waived_findings = Some(0);
        state.truncated = false;
        let html = render_with(FindingsState::Loaded(Box::new(state)));
        assert!(!html.contains("suppressed by active waivers"), "{html}");
        assert!(!html.contains("not complete"), "{html}");
    }

    fn with_one_waived() -> Vec<FindingView> {
        use nzw_contracts::workbench::WaiverView;
        let mut all = sample();
        // The first finding in the list is the one shown in the detail pane.
        all[2].waiver = Some(WaiverView {
            reason: "vendor fix scheduled".to_owned(),
            expires_at_unix_secs: 1_700_000_000,
        });
        all
    }

    #[test]
    fn a_waived_finding_is_marked_with_its_reason_and_the_filter_can_pick_it_or_skip_it() {
        let state = FindingsState::Loaded(Box::new(FindingsData {
            run: RunRef("run-1".to_owned()),
            run_summary: None,
            findings: with_one_waived(),
            truncated: false,
            waived_findings: Some(1),
            waivers_recorded: true,
            is_latest: true,
            verdicts: None,
            coverage: None,
            resources: Vec::new(),
            resources_truncated: false,
        }));
        let html = render_with(state);
        assert!(html.contains("[waived]"), "{html}");
        assert_eq!(html.matches("[waived]").count(), 1, "{html}");
        assert!(
            html.contains("Waived: vendor fix scheduled. The waiver ends 2023-11-14 22:13 UTC."),
            "{html}"
        );
        assert!(
            html.contains("They are marked Waived in the list."),
            "{html}"
        );
        assert!(html.contains("filter-waiver"), "{html}");

        let all = with_one_waived();
        let count = |waiver| {
            ordered(
                &all,
                &FindingFilter {
                    waiver,
                    ..FindingFilter::default()
                },
            )
            .len()
        };
        assert_eq!(count(WaiverFilter::Any), 4);
        assert_eq!(count(WaiverFilter::Waived), 1);
        assert_eq!(count(WaiverFilter::NotWaived), 3);
    }

    #[test]
    fn a_run_that_is_not_the_latest_says_so_and_offers_the_way_back() {
        let mut data = FindingsData {
            run: RunRef("run-1".to_owned()),
            run_summary: None,
            findings: sample(),
            truncated: false,
            waived_findings: None,
            waivers_recorded: true,
            is_latest: true,
            verdicts: None,
            coverage: None,
            resources: Vec::new(),
            resources_truncated: false,
        };
        let latest = render_with(FindingsState::Loaded(Box::new(data.clone())));
        assert!(!latest.contains("not the latest run"), "{latest}");
        assert!(!latest.contains("Show the latest run"), "{latest}");
        data.is_latest = false;
        let older = render_with(FindingsState::Loaded(Box::new(data)));
        assert!(older.contains("This is not the latest run."), "{older}");
        assert!(older.contains("Show the latest run"), "{older}");
        let missing = render_with(FindingsState::Unavailable("gone".to_owned()));
        assert!(
            missing.contains("Show the latest run"),
            "a vanished run can be left: {missing}"
        );
    }

    fn themed() -> Vec<FindingView> {
        let mut all = sample();
        all[0].theme = Theme::TextAlternativesAndMedia;
        all[1].theme = Theme::SecurityHeaders;
        all[2].theme = Theme::SecurityHeaders;
        all[3].theme = Theme::SecurityHeaders;
        all
    }

    #[test]
    fn themes_are_listed_with_their_counts_pages_and_worst_severity_and_the_order_is_printed() {
        let html = render_with(loaded(themed()));
        assert!(html.contains("<h2>Themes</h2>"), "{html}");
        let headers = html.find("Security headers").expect("the theme");
        let alternatives = html.find("Text alternatives and media").expect("the theme");
        assert!(headers < alternatives, "worst severity first: {html}");
        assert!(html.contains("Worst severity first."), "{html}");
        assert!(
            !html.contains("All themes"),
            "no theme is chosen yet: {html}"
        );
        assert!(html.contains("aria-pressed=\"false\""), "{html}");
    }

    #[test]
    fn the_screen_opens_narrowed_by_the_filter_it_is_given() {
        #[derive(Props, Clone, PartialEq)]
        struct P {
            start: FindingFilter,
        }
        let mut dom = VirtualDom::new_with_props(
            |p: P| {
                rsx! {
                    FindingsExplorer {
                        state: loaded(themed()),
                        onlatest: |()| {},
                        start: p.start,
                    }
                }
            },
            P {
                start: FindingFilter {
                    theme: Some(Theme::SecurityHeaders),
                    severity: Some(Severity::Critical),
                    ..FindingFilter::default()
                },
            },
        );
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("All themes"), "a theme is chosen: {html}");
        assert!(
            html.contains("<option value=\"1\" selected=true>Critical"),
            "{html}"
        );
        assert!(html.contains("3 of 4 findings shown"), "{html}");
    }

    #[test]
    fn a_drop_down_position_counts_the_option_that_applies_no_restriction() {
        assert_eq!(option_index(&SEVERITIES, None), 0);
        assert_eq!(option_index(&SEVERITIES, Some(Severity::Critical)), 1);
        assert_eq!(option_index(&SEVERITIES, Some(Severity::Info)), 5);
    }

    #[test]
    fn a_run_without_findings_lists_no_themes() {
        assert!(!render_with(loaded(Vec::new())).contains("<h2>Themes</h2>"));
    }

    #[test]
    fn the_screen_offers_to_export_what_it_shows_and_the_whole_run() {
        let html = render_with(loaded(sample()));
        assert!(html.contains("Whole run (4)"), "{html}");
        assert!(html.contains("What you see (4)"), "{html}");
        assert!(html.contains("for=\"export-format\""), "{html}");
        let empty = render_with(loaded(Vec::new()));
        assert!(
            empty.contains("Whole run (0)") && empty.contains("disabled"),
            "{empty}"
        );
    }

    #[test]
    fn a_waiver_end_that_is_not_a_date_someone_set_is_said_in_words() {
        assert_eq!(waiver_end(i64::MAX), "after the year 9999");
        assert_eq!(waiver_end(-1), "at a time before 1970");
        assert_eq!(waiver_end(1_700_000_000), "2023-11-14 22:13 UTC");
    }

    #[test]
    fn a_screen_without_a_run_claims_nothing() {
        for (state, words) in [
            (FindingsState::Loading, "Reading the evidence store"),
            (FindingsState::NoRun, "Nothing was audited yet"),
            (
                FindingsState::Unavailable("disk gone".to_owned()),
                "nothing is known about the findings: disk gone",
            ),
        ] {
            let html = render_with(state);
            assert!(html.contains(words), "{html}");
            assert!(!html.contains("findings shown"), "{html}");
        }
        let html = render_with(loaded(Vec::new()));
        assert!(html.contains("The run recorded no findings."), "{html}");
    }

    #[test]
    fn persisted_lifecycle_state_renders_when_present_and_stays_absent_when_missing() {
        let mut all = sample();
        for f in &mut all {
            if f.rule_id == "sec.csp" && f.page_url == "https://x.test/a" {
                f.lifecycle_state =
                    Some(nzw_contracts::finding::FindingLifecycleStatus::Verified);
            }
        }
        let html = render_with(loaded(all));
        assert!(html.contains("[verified]"), "{html}");
        assert!(html.contains("<dt>Lifecycle</dt>"), "{html}");
        assert!(html.contains("<dd>Verified</dd>"), "{html}");

        let clean = render_with(loaded(sample()));
        assert!(!clean.contains("[verified]"), "{clean}");
        assert!(!clean.contains("<dt>Lifecycle</dt>"), "{clean}");
    }
}
