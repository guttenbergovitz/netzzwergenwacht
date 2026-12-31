//! The Evidence Explorer: from the product down to the observation a finding stands on.
//!
//! The explorer discloses one level at a time: the run, its quality domains, the issues in a
//! domain (one rule, however many pages), the findings of an issue, and for one finding the
//! observations it cites and where they come from. Each level shows only what the engine
//! recorded. The store keeps the observations findings cite (their source, what was observed and
//! the source excerpt, when one was taken). It does not keep whole response headers,
//! certificates, DOM trees or tool reports, and the screen says so instead of implying them.

use std::collections::BTreeMap;

use dioxus::prelude::*;
use nzw_contracts::verdict::QualityDomain;
use nzw_contracts::workbench::{EvidenceView, FindingView, RunSummaryView};

use crate::code::CodeWindow;
use crate::components::{Panel, SelectList};
use crate::findings::{
    FindingsData, FindingsState, finding_id, latest_button, pages_per_rule, run_notice,
};
use crate::icons::{Icon, IconName};
use crate::overview::{format_utc, severity_label};
use crate::resources::ResourcesPanel;

/// The words for an evidence source, as the engine names it. A source this build does not know is
/// shown under its own name rather than under a guess.
#[must_use]
pub fn source_label(source: &str) -> &str {
    match source {
        "http_status" => "HTTP status",
        "http_final_url" => "Final URL",
        "http_redirect_chain" => "Redirect chain",
        "http_headers" => "Response headers",
        "http_timing" => "HTTP timing",
        "http_body" => "Page body",
        "tls_certificate" => "TLS certificate",
        "browser_runtime" => "Browser runtime events",
        "lighthouse_report" => "Lighthouse report",
        "axe_report" => "axe-core report",
        "visual_layout" => "Layout and visual assets",
        "probe_exchange" => "Access control probe",
        other => other,
    }
}

/// How many findings and observations a domain holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainTally {
    /// The domain.
    pub domain: QualityDomain,
    /// Findings raised in it.
    pub findings: usize,
    /// Observations those findings cite.
    pub observations: usize,
}

/// The domains that have findings, in the engine's display order. A domain with none is not
/// listed: this screen holds evidence, and the Domains screen says what each domain concluded.
#[must_use]
pub fn domain_tallies(findings: &[FindingView]) -> Vec<DomainTally> {
    QualityDomain::ALL
        .into_iter()
        .filter_map(|domain| {
            let mine: Vec<_> = findings.iter().filter(|f| f.domain == domain).collect();
            (!mine.is_empty()).then(|| DomainTally {
                domain,
                findings: mine.len(),
                observations: mine.iter().map(|f| f.evidence.len()).sum(),
            })
        })
        .collect()
}

/// One rule within a domain: the same cause, seen on one or more pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue<'a> {
    /// The rule.
    pub rule_id: &'a str,
    /// Its findings, most severe first, then by page.
    pub findings: Vec<&'a FindingView>,
    /// Distinct pages it was raised on, over the whole run.
    pub pages: usize,
}

/// The issues of a domain, the most severe first, then the widest, then by rule.
#[must_use]
pub fn issues_in(findings: &[FindingView], domain: QualityDomain) -> Vec<Issue<'_>> {
    let pages = pages_per_rule(findings);
    let mut by_rule: BTreeMap<&str, Vec<&FindingView>> = BTreeMap::new();
    for finding in findings.iter().filter(|f| f.domain == domain) {
        by_rule
            .entry(finding.rule_id.as_str())
            .or_default()
            .push(finding);
    }
    let mut issues: Vec<Issue<'_>> = by_rule
        .into_iter()
        .map(|(rule_id, mut found)| {
            found.sort_by_key(|f| {
                (
                    std::cmp::Reverse(f.severity),
                    f.page_url.as_str(),
                    f.finding_index,
                )
            });
            Issue {
                rule_id,
                pages: pages.get(rule_id).copied().unwrap_or(0),
                findings: found,
            }
        })
        .collect();
    issues.sort_by_key(|issue| {
        (
            std::cmp::Reverse(issue.findings.first().map(|f| f.severity)),
            std::cmp::Reverse(issue.pages),
            issue.rule_id,
        )
    });
    issues
}

/// How many observations of the run come from each evidence source.
#[must_use]
pub fn observations_per_source(findings: &[FindingView]) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for evidence in findings.iter().flat_map(|f| &f.evidence) {
        *counts.entry(evidence.source.as_str()).or_insert(0) += 1;
    }
    counts
}

/// Where the reader is: each level narrows the one before.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Path {
    domain: Option<QualityDomain>,
    rule: Option<String>,
    finding: Option<String>,
}

/// The Evidence Explorer.
#[component]
pub fn EvidenceExplorer(state: FindingsState, onlatest: EventHandler<()>) -> Element {
    match state {
        FindingsState::Loaded(data) => rsx! { Explorer { data: *data, onlatest } },
        FindingsState::Loading => rsx! {
            Panel { title: "Evidence".to_owned(), p { "Reading the evidence store…" } }
        },
        FindingsState::Unavailable(reason) => rsx! {
            Panel { title: "Evidence".to_owned(),
                p { class: "nzw-notice",
                    "The evidence store could not be read, so nothing is known about the evidence: {reason}"
                }
                {latest_button(onlatest)}
            }
        },
        FindingsState::NoRun => rsx! {
            Panel { title: "Evidence".to_owned(),
                p { "Nothing was audited yet, so there is no evidence. Start an audit to collect some." }
            }
        },
    }
}

#[component]
fn Explorer(
    data: FindingsData,
    onlatest: EventHandler<()>,
    #[props(default)] start: Path,
) -> Element {
    let mut path = use_signal(|| start);
    let mut selected = use_signal(|| 0_usize);
    let here = path();
    let mut go = move |next: Path| {
        path.set(next);
        selected.set(0);
    };

    let crumbs = {
        let mut crumbs = vec![("Run".to_owned(), Path::default())];
        if let Some(domain) = here.domain {
            let to = Path {
                domain: Some(domain),
                ..Path::default()
            };
            crumbs.push((domain.label().to_owned(), to));
            if let Some(rule) = here.rule.as_ref() {
                let to = Path {
                    domain: Some(domain),
                    rule: Some(rule.clone()),
                    finding: None,
                };
                crumbs.push((rule.clone(), to));
                if let Some(finding) = here.finding.as_ref() {
                    crumbs.push((finding.clone(), here.clone()));
                }
            }
        }
        crumbs
    };
    let last = crumbs.len() - 1;

    rsx! {
        Panel { title: "Evidence".to_owned(),
            nav { class: "nzw-crumbs", "aria-label": "Where you are",
                for (index, (label, to)) in crumbs.into_iter().enumerate() {
                    if index > 0 {
                        Icon { name: IconName::ChevronRight }
                    }
                    if index == last {
                        span { key: "{index}", "aria-current": "page", class: "nzw-mono", "{label}" }
                    } else {
                        button {
                            key: "{index}",
                            class: "nzw-link nzw-mono",
                            r#type: "button",
                            onclick: move |_| go(to.clone()),
                            "{label}"
                        }
                    }
                }
            }
            {run_notice(&data, onlatest)}
            if data.truncated {
                p { class: "nzw-notice",
                    "The run has more findings than were read, so some evidence is not listed here."
                }
            }
        }
        {level(&data, &here, selected(), selected, go)}
    }
}

/// What every level needs to list its entries and to go one level down.
#[derive(Clone, Copy)]
struct Nav<G: FnMut(Path) + Copy + 'static> {
    current: usize,
    selected: Signal<usize>,
    go: G,
}

/// The level the path points at.
fn level(
    data: &FindingsData,
    here: &Path,
    current: usize,
    selected: Signal<usize>,
    go: impl FnMut(Path) + Copy + 'static,
) -> Element {
    let nav = Nav {
        current,
        selected,
        go,
    };
    match (here.domain, here.rule.as_ref(), here.finding.as_ref()) {
        (None, _, _) => domains_level(data, nav),
        (Some(domain), None, _) => issues_level(&data.findings, domain, nav),
        (Some(domain), Some(rule), None) => findings_level(&data.findings, domain, rule, nav),
        (Some(_), Some(_), Some(id)) => data
            .findings
            .iter()
            .find(|f| finding_id(f) == *id)
            .map_or_else(
                || {
                    rsx! {
                        Panel { title: "Finding".to_owned(),
                            p { "This finding is not in the run that was read." }
                        }
                    }
                },
                |finding| observations(data, finding),
            ),
    }
}

fn domains_level(data: &FindingsData, nav: Nav<impl FnMut(Path) + Copy + 'static>) -> Element {
    let mut go = nav.go;
    let tallies = domain_tallies(&data.findings);
    let items: Vec<String> = tallies
        .iter()
        .map(|t| {
            format!(
                "{}  {} finding(s), {} observation(s)",
                t.domain.label(),
                t.findings,
                t.observations
            )
        })
        .collect();
    rsx! {
        {provenance_run(data)}
        Panel { title: "Quality domains with findings".to_owned(),
            {list(
                "evidence-domains",
                "Quality domains with findings",
                items,
                "The run raised no findings, so it cites no evidence.",
                nav.current,
                nav.selected,
                move |index| {
                    if let Some(tally) = tallies.get(index) {
                        go(Path { domain: Some(tally.domain), ..Path::default() });
                    }
                },
            )}
        }
        {retention(&data.findings)}
        ResourcesPanel { resources: data.resources.clone(), truncated: data.resources_truncated }
    }
}

fn issues_level(
    findings: &[FindingView],
    domain: QualityDomain,
    nav: Nav<impl FnMut(Path) + Copy + 'static>,
) -> Element {
    let mut go = nav.go;
    let issues = issues_in(findings, domain);
    let items: Vec<String> = issues
        .iter()
        .map(|issue| {
            let worst = issue
                .findings
                .first()
                .map_or("", |f| severity_label(f.severity));
            format!(
                "{worst:<8} {}  {} finding(s) on {} page(s)",
                issue.rule_id,
                issue.findings.len(),
                issue.pages
            )
        })
        .collect();
    let rules: Vec<String> = issues.iter().map(|i| i.rule_id.to_owned()).collect();
    rsx! {
        Panel { title: format!("Issues in {}", domain.label()),
            {list(
                "evidence-issues",
                "Issues",
                items,
                "No finding in this domain.",
                nav.current,
                nav.selected,
                move |index| {
                    if let Some(rule) = rules.get(index) {
                        go(Path {
                            domain: Some(domain),
                            rule: Some(rule.clone()),
                            finding: None,
                        });
                    }
                },
            )}
        }
    }
}

fn findings_level(
    findings: &[FindingView],
    domain: QualityDomain,
    rule: &str,
    nav: Nav<impl FnMut(Path) + Copy + 'static>,
) -> Element {
    let mut go = nav.go;
    let mine: Vec<&FindingView> = issues_in(findings, domain)
        .into_iter()
        .find(|issue| issue.rule_id == rule)
        .map_or_else(Vec::new, |issue| issue.findings);
    let items: Vec<String> = mine
        .iter()
        .map(|f| {
            format!(
                "{:<8} {}  {}",
                severity_label(f.severity),
                f.page_url,
                f.title
            )
        })
        .collect();
    let ids: Vec<String> = mine.iter().map(|f| finding_id(f)).collect();
    let rule = rule.to_owned();
    rsx! {
        Panel { title: format!("Findings of {rule}"),
            {list(
                "evidence-findings",
                "Findings",
                items,
                "No finding for this rule.",
                nav.current,
                nav.selected,
                move |index| {
                    if let Some(id) = ids.get(index) {
                        go(Path {
                            domain: Some(domain),
                            rule: Some(rule.clone()),
                            finding: Some(id.clone()),
                        });
                    }
                },
            )}
        }
    }
}

fn list(
    id: &str,
    label: &str,
    items: Vec<String>,
    empty: &str,
    current: usize,
    mut selected: Signal<usize>,
    onactivate: impl FnMut(usize) + 'static,
) -> Element {
    if items.is_empty() {
        let empty = empty.to_owned();
        return rsx! { p { "{empty}" } };
    }
    let mut onactivate = onactivate;
    rsx! {
        div { class: "nzw-mono",
            SelectList {
                id: id.to_owned(),
                label: label.to_owned(),
                items,
                selected: current,
                onselect: move |index: usize| selected.set(index),
                onactivate: move |index: usize| onactivate(index),
            }
        }
        p { class: "nzw-hint", "Enter or a click goes one level down." }
    }
}

fn provenance_run(data: &FindingsData) -> Element {
    let Some(summary) = data.run_summary.as_ref() else {
        return rsx! {
            Panel { title: "Run".to_owned(),
                p { "Run " code { "{data.run.as_str()}" } ". Its details could not be read." }
            }
        };
    };
    run_facts(summary)
}

fn run_facts(summary: &RunSummaryView) -> Element {
    let recorded = format_utc(summary.recorded_at_unix_secs);
    rsx! {
        Panel { title: "Run".to_owned(),
            dl { class: "nzw-facts",
                dt { "Run" }
                dd { code { "{summary.run.as_str()}" } }
                dt { "Application" }
                dd { code { "{summary.application}" } }
                dt { "Seed" }
                dd { code { "{summary.seed_url}" } }
                dt { "Recorded" }
                dd { "{recorded}" }
            }
        }
    }
}

/// What the store keeps of the evidence, and what it does not.
fn retention(findings: &[FindingView]) -> Element {
    let counts = observations_per_source(findings);
    rsx! {
        Panel { title: "What the engine retains".to_owned(),
            p {
                "The store keeps the observations that findings cite: where each came from, what was observed and, when one was taken, the line of source it points at. It does not keep whole response headers, certificates, DOM trees or tool reports, so those cannot be opened from here."
            }
            if counts.is_empty() {
                p { "This run cites no observations." }
            } else {
                table { class: "nzw-table",
                    thead {
                        tr {
                            th { scope: "col", "Source" }
                            th { scope: "col", "Observations" }
                        }
                    }
                    tbody {
                        for (source , count) in counts {
                            tr { key: "{source}",
                                td { "{source_label(source)}" }
                                td { "{count}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn observations(data: &FindingsData, finding: &FindingView) -> Element {
    let recorded = data
        .run_summary
        .as_ref()
        .map(|summary| format_utc(summary.recorded_at_unix_secs));
    let identity = finding_id(finding);
    rsx! {
        Panel { title: "Observations".to_owned(),
            h3 { "{finding.title}" }
            if finding.evidence.is_empty() {
                p { "No evidence reference was recorded with this finding. The finding stands without a recorded observation." }
            } else {
                ul { class: "nzw-plain",
                    for (index , item) in finding.evidence.iter().enumerate() {
                        li { key: "{index}", {observation(item)} }
                    }
                }
            }
        }
        Panel { title: "Provenance".to_owned(),
            dl { class: "nzw-facts",
                dt { "Run" }
                dd { code { "{data.run.as_str()}" } }
                dt { "Recorded" }
                dd {
                    if let Some(recorded) = recorded {
                        "{recorded}"
                    } else {
                        "not read"
                    }
                }
                dt { "Page" }
                dd { code { "{finding.page_url}" } }
                dt { "Finding" }
                dd { code { "{identity}" } }
                dt { "Rule" }
                dd { code { "{finding.rule_id}" } }
                dt { "Raised by" }
                dd { "{finding.dwarf}" }
                dt { "Domain" }
                dd { "{finding.domain.label()}" }
                dt { "Sources" }
                dd {
                    if finding.evidence.is_empty() {
                        "none"
                    } else {
                        {finding
                            .evidence
                            .iter()
                            .map(|e| source_label(&e.source))
                            .collect::<Vec<_>>()
                            .join(", ")}
                    }
                }
            }
        }
    }
}

fn observation(item: &EvidenceView) -> Element {
    rsx! {
        h3 { "{source_label(&item.source)}" }
        p { "{item.detail}" }
        if let Some(excerpt) = item.excerpt.as_ref() {
            CodeWindow { excerpt: excerpt.clone(), source: item.source.clone() }
        } else {
            p { class: "nzw-hint", "No source excerpt was taken for this observation." }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::finding::{Confidence, Severity};
    use nzw_contracts::workbench::{ExcerptView, RunRef};

    fn evidence(source: &str, detail: &str, excerpt: bool) -> EvidenceView {
        EvidenceView {
            source: source.to_owned(),
            detail: detail.to_owned(),
            excerpt: excerpt.then(|| ExcerptView {
                location: "https://x.test/a".to_owned(),
                line: Some(3),
                column: None,
                snippet: "server: nginx".to_owned(),
                highlight: None,
                label: None,
                help: None,
            }),
        }
    }

    fn finding(
        rule: &str,
        page: &str,
        index: usize,
        severity: Severity,
        domain: QualityDomain,
        evidence: Vec<EvidenceView>,
    ) -> FindingView {
        FindingView {
            theme: nzw_contracts::theme::Theme::Other,
            page_url: page.to_owned(),
            finding_index: index,
            domain,
            rule_id: rule.to_owned(),
            dwarf: "SicherheitsZwerg".to_owned(),
            severity,
            confidence: Confidence::High,
            title: format!("{rule} title"),
            summary: String::new(),
            remediation: None,
            evidence,
            waiver: None,
            lifecycle_state: None,
        }
    }

    fn sample() -> Vec<FindingView> {
        use QualityDomain::{Accessibility, SurfaceSecurity};
        use Severity::{Critical, Medium};
        vec![
            finding(
                "sec.csp",
                "https://x.test/a",
                0,
                Critical,
                SurfaceSecurity,
                vec![
                    evidence("http_headers", "header=content-security-policy", true),
                    evidence("http_status", "status=200", false),
                ],
            ),
            finding(
                "sec.csp",
                "https://x.test/b",
                0,
                Critical,
                SurfaceSecurity,
                vec![evidence(
                    "http_headers",
                    "header=content-security-policy",
                    false,
                )],
            ),
            finding(
                "a11y.alt",
                "https://x.test/a",
                1,
                Medium,
                Accessibility,
                Vec::new(),
            ),
        ]
    }

    fn data(findings: Vec<FindingView>) -> FindingsData {
        FindingsData {
            run: RunRef("run-1".to_owned()),
            run_summary: Some(RunSummaryView {
                run: RunRef("run-1".to_owned()),
                application: "https://x.test/".to_owned(),
                seed_url: "https://x.test/".to_owned(),
                recorded_at_unix_secs: 1_700_000_000,
                complete: true,
                discovered_urls: 2,
                overall: None,
                acceptance: None,
            }),
            findings,
            truncated: false,
            waived_findings: None,
            waivers_recorded: true,
            is_latest: true,
            verdicts: None,
            coverage: None,
            resources: Vec::new(),
            resources_truncated: false,
        }
    }

    fn render_with(state: FindingsState) -> String {
        fn app(state: FindingsState) -> Element {
            rsx! { EvidenceExplorer { state, onlatest: |()| {} } }
        }
        let mut dom = VirtualDom::new_with_props(app, state);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn domains_without_findings_are_not_listed_and_counts_come_from_the_findings() {
        let tallies = domain_tallies(&sample());
        assert_eq!(
            tallies,
            [
                DomainTally {
                    domain: QualityDomain::Accessibility,
                    findings: 1,
                    observations: 0
                },
                DomainTally {
                    domain: QualityDomain::SurfaceSecurity,
                    findings: 2,
                    observations: 3
                },
            ]
        );
    }

    #[test]
    fn an_issue_is_one_rule_with_its_findings_most_severe_first_and_its_reach_over_the_run() {
        let all = sample();
        let issues = issues_in(&all, QualityDomain::SurfaceSecurity);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].rule_id, "sec.csp");
        assert_eq!(issues[0].pages, 2);
        let ids: Vec<_> = issues[0].findings.iter().map(|f| finding_id(f)).collect();
        assert_eq!(ids, ["https://x.test/a#0", "https://x.test/b#0"]);
        assert_eq!(issues_in(&all, QualityDomain::Privacy).len(), 0);
    }

    #[test]
    fn observations_are_counted_by_source_and_unknown_sources_keep_their_own_name() {
        let all = sample();
        let counts = observations_per_source(&all);
        assert_eq!(counts.get("http_headers"), Some(&2));
        assert_eq!(counts.get("http_status"), Some(&1));
        assert_eq!(source_label("http_headers"), "Response headers");
        assert_eq!(source_label("future_source"), "future_source");
    }

    #[test]
    fn the_first_level_shows_the_run_the_domains_and_what_is_not_retained() {
        let html = render_with(FindingsState::Loaded(Box::new(data(sample()))));
        assert!(html.contains("run-1"), "{html}");
        assert!(html.contains("2023-11-14 22:13 UTC"), "{html}");
        assert!(
            html.contains("Surface Security  2 finding(s), 3 observation(s)"),
            "{html}"
        );
        assert!(
            !html.contains("Privacy  "),
            "a domain without findings is absent: {html}"
        );
        assert!(
            html.contains("does not keep whole response headers"),
            "{html}"
        );
        assert!(
            html.contains("<td>Response headers</td><td>2</td>"),
            "{html}"
        );
        assert!(html.contains("aria-current=\"page\""), "{html}");
        assert!(
            html.contains("The run recorded no subresources."),
            "the resources are part of the first level: {html}"
        );
    }

    #[test]
    fn an_older_run_is_labelled_as_one_and_the_latest_is_not() {
        let mut older = data(sample());
        older.is_latest = false;
        let html = render_with(FindingsState::Loaded(Box::new(older)));
        assert!(html.contains("This is not the latest run."), "{html}");
        assert!(html.contains("Show the latest run"), "{html}");
        let latest = render_with(FindingsState::Loaded(Box::new(data(sample()))));
        assert!(!latest.contains("not the latest run"), "{latest}");
    }

    #[test]
    fn a_run_without_findings_says_it_cites_no_evidence() {
        let html = render_with(FindingsState::Loaded(Box::new(data(Vec::new()))));
        assert!(
            html.contains("The run raised no findings, so it cites no evidence."),
            "{html}"
        );
        assert!(html.contains("This run cites no observations."), "{html}");
    }

    #[test]
    fn a_screen_without_a_run_claims_nothing() {
        for (state, words) in [
            (FindingsState::Loading, "Reading the evidence store"),
            (FindingsState::NoRun, "there is no evidence"),
            (
                FindingsState::Unavailable("disk gone".to_owned()),
                "nothing is known about the evidence: disk gone",
            ),
        ] {
            let html = render_with(state);
            assert!(html.contains(words), "{html}");
            assert!(!html.contains("What the engine retains"), "{html}");
        }
    }

    #[test]
    fn a_finding_shows_its_observations_with_excerpts_and_its_provenance() {
        let all = sample();
        let finding = &all[0];
        let mut dom = VirtualDom::new_with_props(
            |p: ObservationProps| observations(&p.data, &p.finding),
            ObservationProps {
                data: data(all.clone()),
                finding: finding.clone(),
            },
        );
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(html.contains("Response headers"), "{html}");
        assert!(html.contains("header=content-security-policy"), "{html}");
        assert!(html.contains("class=\"nzw-code\""), "the excerpt: {html}");
        assert!(
            html.contains("No source excerpt was taken"),
            "the second observation: {html}"
        );
        assert!(html.contains("https://x.test/a#0"), "{html}");
        assert!(html.contains("Response headers, HTTP status"), "{html}");
        assert!(html.contains("2023-11-14 22:13 UTC"), "{html}");
    }

    #[test]
    fn a_finding_without_observations_says_it_stands_without_one() {
        let all = sample();
        let mut dom = VirtualDom::new_with_props(
            |p: ObservationProps| observations(&p.data, &p.finding),
            ObservationProps {
                data: data(all.clone()),
                finding: all[2].clone(),
            },
        );
        dom.rebuild_in_place();
        let html = dioxus_ssr::render(&dom);
        assert!(
            html.contains("stands without a recorded observation"),
            "{html}"
        );
        assert!(html.contains("<dd>none</dd>"), "{html}");
    }

    fn render_at(path: Path, findings: Vec<FindingView>) -> String {
        #[derive(Props, Clone, PartialEq)]
        struct AtProps {
            path: Path,
            data: FindingsData,
        }
        let mut dom = VirtualDom::new_with_props(
            |p: AtProps| rsx! { Explorer { data: p.data, onlatest: |()| {}, start: p.path } },
            AtProps {
                path,
                data: data(findings),
            },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn each_level_lists_only_what_belongs_to_the_one_above() {
        let domain = Path {
            domain: Some(QualityDomain::SurfaceSecurity),
            ..Path::default()
        };
        let issues = render_at(domain.clone(), sample());
        assert!(issues.contains("Issues in Surface Security"), "{issues}");
        assert!(
            issues.contains("sec.csp  2 finding(s) on 2 page(s)"),
            "{issues}"
        );
        assert!(!issues.contains("a11y.alt"), "{issues}");
        assert!(!issues.contains("What the engine retains"), "{issues}");

        let rule = Path {
            rule: Some("sec.csp".to_owned()),
            ..domain
        };
        let findings = render_at(rule.clone(), sample());
        assert!(findings.contains("Findings of sec.csp"), "{findings}");
        assert!(findings.contains("https://x.test/b"), "{findings}");

        let one = Path {
            finding: Some("https://x.test/b#0".to_owned()),
            ..rule
        };
        let observations = render_at(one, sample());
        assert!(observations.contains("Provenance"), "{observations}");
        assert!(
            observations.contains("https://x.test/b#0"),
            "{observations}"
        );
        assert!(
            observations.contains("aria-current=\"page\""),
            "{observations}"
        );
        assert_eq!(
            observations.matches("<button").count(),
            3,
            "the run, the domain and the rule lead back up: {observations}"
        );
    }

    #[test]
    fn a_finding_that_is_not_in_the_run_is_said_to_be_missing_not_invented() {
        let path = Path {
            domain: Some(QualityDomain::SurfaceSecurity),
            rule: Some("sec.csp".to_owned()),
            finding: Some("https://x.test/gone#9".to_owned()),
        };
        let html = render_at(path, sample());
        assert!(html.contains("is not in the run that was read"), "{html}");
    }

    #[derive(Props, Clone, PartialEq)]
    struct ObservationProps {
        data: FindingsData,
        finding: FindingView,
    }
}
