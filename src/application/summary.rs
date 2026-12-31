//! The business summary of a run, written from facts the engine recorded (ADR 0048).
//!
//! [`compose`] is a pure function: the same facts give the same lines in the same order. Every
//! line pairs a sentence with the fact it states. What could not be established comes before
//! anything good, a change is reported only when two comparable complete runs differ in a
//! verdict, and nothing here says that a product is healthy, safe or compliant.

use nzw_contracts::summary::{SummaryLine, SummaryTopic, SummaryView};
use nzw_contracts::theme::theme_tallies;
use nzw_contracts::verdict::{DomainVerdict, QualityDomain};
use nzw_contracts::workbench::{DomainView, FindingView, RunDetailView, VerdictsView};

/// What the summary is written from.
pub(super) struct SummaryFacts<'a> {
    /// The run the summary is about.
    pub detail: &'a RunDetailView,
    /// The findings that were read for the run.
    pub findings: &'a [FindingView],
    /// Whether the run holds more findings than were read.
    pub findings_truncated: bool,
    /// The previous comparable run, when there is one.
    pub previous: Option<&'a RunDetailView>,
}

fn line(topic: SummaryTopic, text: String, fact: String) -> SummaryLine {
    SummaryLine { topic, text, fact }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// "A", "A and B", "A, B and C".
fn list(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [only] => (*only).to_owned(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

fn domains_with(verdicts: &VerdictsView, wanted: DomainVerdict) -> Vec<&DomainView> {
    verdicts
        .domains
        .iter()
        .filter(|domain| domain.verdict == wanted)
        .collect()
}

fn names(domains: &[&DomainView]) -> Vec<&'static str> {
    domains.iter().map(|d| d.domain.label()).collect()
}

fn gaps(facts: &SummaryFacts<'_>, lines: &mut Vec<SummaryLine>) {
    let coverage = &facts.detail.coverage;
    if !coverage.complete {
        lines.push(line(
            SummaryTopic::PartialCrawl,
            format!(
                "The crawl did not finish: {} of {} discovered pages were analysed, so the findings cover only part of the application.",
                coverage.analysed, coverage.discovered
            ),
            format!(
                "Coverage: analysed {}, discovered {}, complete: no",
                coverage.analysed, coverage.discovered
            ),
        ));
    }
    if facts.findings_truncated {
        lines.push(line(
            SummaryTopic::TruncatedFindings,
            format!(
                "The run holds more findings than the {} that were read, so the counts of findings are not complete.",
                facts.findings.len()
            ),
            format!("Findings read: {}, the run holds more", facts.findings.len()),
        ));
    }
    let Some(verdicts) = &facts.detail.verdicts else {
        return;
    };
    for (topic, verdict, sentence) in [
        (
            SummaryTopic::NotEvaluated,
            DomainVerdict::NotEvaluated,
            "No check ran for",
        ),
        (
            SummaryTopic::ExecutionError,
            DomainVerdict::ExecutionError,
            "Collecting evidence failed for",
        ),
        (
            SummaryTopic::InsufficientEvidence,
            DomainVerdict::InsufficientEvidence,
            "The evidence was not enough to judge",
        ),
    ] {
        let found = names(&domains_with(verdicts, verdict));
        if !found.is_empty() {
            lines.push(line(
                topic,
                format!("{sentence}: {}.", list(&found)),
                format!("Verdict {}: {}", verdict.label(), found.join(", ")),
            ));
        }
    }
    let unavailable: usize = verdicts.domains.iter().map(|d| d.checks_unavailable).sum();
    if unavailable > 0 {
        lines.push(line(
            SummaryTopic::ChecksUnavailable,
            format!(
                "{} could not run, so the verdicts rest on the checks that did.",
                plural(unavailable, "check", "checks")
            ),
            format!("Checks skipped or unavailable, all domains: {unavailable}"),
        ));
    }
}

fn standing(verdicts: &VerdictsView, lines: &mut Vec<SummaryLine>) {
    let failing = domains_with(verdicts, DomainVerdict::Fail);
    if failing.is_empty() {
        if !domains_with(verdicts, DomainVerdict::Pass).is_empty() {
            lines.push(line(
                SummaryTopic::NoneFailed,
                "No domain failed in the checks that ran.".to_owned(),
                format!(
                    "Verdict {}: none; {} passed",
                    DomainVerdict::Fail.label(),
                    domains_with(verdicts, DomainVerdict::Pass).len()
                ),
            ));
        }
    } else {
        let each: Vec<String> = failing
            .iter()
            .map(|d| {
                format!(
                    "{} ({})",
                    d.domain.label(),
                    plural(
                        d.critical_high,
                        "critical or high finding",
                        "critical or high findings"
                    )
                )
            })
            .collect();
        lines.push(line(
            SummaryTopic::Failing,
            format!("Failed: {}.", each.join(", ")),
            format!(
                "Verdict {}: {}",
                DomainVerdict::Fail.label(),
                each.join(", ")
            ),
        ));
    }
    if verdicts
        .domains
        .iter()
        .any(|d| d.domain == QualityDomain::Accessibility)
    {
        lines.push(line(
            SummaryTopic::Accessibility,
            "Automated accessibility checks do not prove conformance with WCAG or the European Accessibility Act.".to_owned(),
            "Accessibility is part of the run's verdicts".to_owned(),
        ));
    }
}

fn changes(facts: &SummaryFacts<'_>, lines: &mut Vec<SummaryLine>) {
    let (Some(previous), Some(now)) = (
        facts.previous.filter(|p| p.verdicts.is_some()),
        facts.detail.verdicts.as_ref(),
    ) else {
        return;
    };
    let Some(before) = previous.verdicts.as_ref() else {
        return;
    };
    if !previous.coverage.complete || !facts.detail.coverage.complete {
        lines.push(line(
            SummaryTopic::ChangeNotReported,
            "Changes since the previous comparable run are not reported, because at least one of the two runs analysed only part of the application.".to_owned(),
            format!(
                "Coverage complete: previous run {}, this run {}",
                yes_no(previous.coverage.complete),
                yes_no(facts.detail.coverage.complete)
            ),
        ));
        return;
    }
    for domain in &now.domains {
        let Some(was) = before.domains.iter().find(|d| d.domain == domain.domain) else {
            continue;
        };
        if was.verdict != domain.verdict {
            lines.push(line(
                SummaryTopic::Change,
                format!(
                    "{} changed from {} to {} since the previous comparable run.",
                    domain.domain.label(),
                    was.verdict.label().to_lowercase(),
                    domain.verdict.label().to_lowercase()
                ),
                format!(
                    "{}: {} in run {}, {} in run {}",
                    domain.domain.label(),
                    was.verdict.label(),
                    previous.summary.run.as_str(),
                    domain.verdict.label(),
                    facts.detail.summary.run.as_str()
                ),
            ));
        }
    }
}

const fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn start_with(facts: &SummaryFacts<'_>, lines: &mut Vec<SummaryLine>) {
    let open = facts.findings.iter().filter(|f| f.waiver.is_none());
    if let Some(top) = theme_tallies(open).first() {
        lines.push(line(
            SummaryTopic::StartWith,
            format!(
                "Start with {}: {}, the worst of {} severity, on {}.",
                top.theme.label().to_lowercase(),
                plural(top.findings, "finding", "findings"),
                top.worst.label().to_lowercase(),
                plural(top.pages, "page", "pages")
            ),
            format!(
                "Theme {}: {} findings, worst {}, {} pages; themes are ordered by worst severity, then by findings",
                top.theme.label(),
                top.findings,
                top.worst.label(),
                top.pages
            ),
        ));
    }
}

/// Writes the summary of the run in `facts`.
pub(super) fn compose(facts: &SummaryFacts<'_>) -> SummaryView {
    let mut lines = Vec::new();
    if facts.detail.verdicts.is_none() {
        lines.push(line(
            SummaryTopic::NoVerdict,
            "This run recorded no verdict, so nothing is said about the quality domains."
                .to_owned(),
            "Verdicts: none recorded for the run".to_owned(),
        ));
    }
    gaps(facts, &mut lines);
    if let Some(verdicts) = &facts.detail.verdicts {
        standing(verdicts, &mut lines);
    }
    changes(facts, &mut lines);
    start_with(facts, &mut lines);
    SummaryView {
        run: facts.detail.summary.run.clone(),
        lines,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::finding::{Confidence, Severity};
    use nzw_contracts::theme::Theme;
    use nzw_contracts::workbench::{CoverageView, RunRef, RunSummaryView, WaiverView};

    fn coverage(complete: bool) -> CoverageView {
        CoverageView {
            discovered: 20,
            fetched: 8,
            analysed: if complete { 20 } else { 8 },
            failed: 0,
            skipped_budget: 0,
            cancelled: 0,
            robots_blocked: 0,
            complete,
            budget_exhausted: false,
            deadline_reached: None,
            cancelled_by_request: None,
        }
    }

    fn domain(
        domain: QualityDomain,
        verdict: DomainVerdict,
        high: usize,
        off: usize,
    ) -> DomainView {
        DomainView {
            domain,
            verdict,
            critical_high: high,
            medium: 0,
            low_info: 0,
            checks_unavailable: off,
            rationale: String::new(),
        }
    }

    fn detail(id: &str, complete: bool, domains: Option<Vec<DomainView>>) -> RunDetailView {
        RunDetailView {
            summary: RunSummaryView {
                run: RunRef(id.to_owned()),
                application: "https://x.test".to_owned(),
                seed_url: "https://x.test/".to_owned(),
                recorded_at_unix_secs: 0,
                complete,
                discovered_urls: 20,
                overall: None,
                acceptance: None,
            },
            coverage: coverage(complete),
            verdicts: domains.map(|domains| VerdictsView {
                overall: DomainVerdict::Pass,
                domains,
                blockers: Vec::new(),
                limitations: Vec::new(),
                acceptance: None,
            }),
        }
    }

    fn finding(theme: Theme, page: &str, severity: Severity, waived: bool) -> FindingView {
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
            waiver: waived.then(|| WaiverView {
                reason: "accepted".to_owned(),
                expires_at_unix_secs: 0,
            }),
            lifecycle_state: None,
        }
    }

    fn write(
        detail: &RunDetailView,
        findings: &[FindingView],
        previous: Option<&RunDetailView>,
    ) -> SummaryView {
        compose(&SummaryFacts {
            detail,
            findings,
            findings_truncated: false,
            previous,
        })
    }

    fn texts(view: &SummaryView) -> Vec<&str> {
        view.lines.iter().map(|l| l.text.as_str()).collect()
    }

    #[test]
    fn each_kind_of_line_states_exactly_its_fact() {
        let d = detail(
            "now",
            false,
            Some(vec![
                domain(QualityDomain::SurfaceSecurity, DomainVerdict::Fail, 3, 2),
                domain(QualityDomain::Privacy, DomainVerdict::Fail, 1, 0),
                domain(
                    QualityDomain::Performance,
                    DomainVerdict::NotEvaluated,
                    0,
                    1,
                ),
                domain(
                    QualityDomain::Reliability,
                    DomainVerdict::ExecutionError,
                    0,
                    0,
                ),
                domain(
                    QualityDomain::Discoverability,
                    DomainVerdict::InsufficientEvidence,
                    0,
                    0,
                ),
                domain(QualityDomain::Accessibility, DomainVerdict::Pass, 0, 0),
            ]),
        );
        let findings = [
            finding(Theme::SecurityHeaders, "a", Severity::Critical, false),
            finding(Theme::SecurityHeaders, "b", Severity::High, false),
        ];
        let view = write(&d, &findings, None);
        assert_eq!(
            texts(&view),
            [
                "The crawl did not finish: 8 of 20 discovered pages were analysed, so the findings cover only part of the application.",
                "No check ran for: Performance.",
                "Collecting evidence failed for: Reliability.",
                "The evidence was not enough to judge: Discoverability.",
                "3 checks could not run, so the verdicts rest on the checks that did.",
                "Failed: Surface Security (3 critical or high findings), Privacy (1 critical or high finding).",
                "Automated accessibility checks do not prove conformance with WCAG or the European Accessibility Act.",
                "Start with security headers: 2 findings, the worst of critical severity, on 2 pages.",
            ]
        );
        assert_eq!(view.run.as_str(), "now");
        assert_eq!(
            view.lines[0].fact,
            "Coverage: analysed 8, discovered 20, complete: no"
        );
        assert!(view.lines.iter().all(|l| !l.fact.is_empty()));
    }

    #[test]
    fn what_could_not_be_established_comes_before_any_good_news() {
        let d = detail(
            "now",
            false,
            Some(vec![
                domain(QualityDomain::Privacy, DomainVerdict::Pass, 0, 0),
                domain(
                    QualityDomain::Performance,
                    DomainVerdict::NotEvaluated,
                    0,
                    0,
                ),
            ]),
        );
        let view = write(&d, &[], None);
        let topics: Vec<_> = view.lines.iter().map(|l| l.topic).collect();
        assert!(topics.contains(&SummaryTopic::NoneFailed));
        assert!(topics.windows(2).all(|pair| pair[0] <= pair[1]));
        let first_good = topics.iter().position(|t| !t.is_gap());
        let last_gap = topics.iter().rposition(|t| t.is_gap());
        assert!(last_gap < first_good);
    }

    #[test]
    fn a_run_without_a_verdict_says_so_and_says_nothing_about_the_domains() {
        let view = write(&detail("now", true, None), &[], None);
        assert_eq!(
            texts(&view),
            ["This run recorded no verdict, so nothing is said about the quality domains."]
        );
    }

    #[test]
    fn no_failure_is_said_only_when_a_domain_passed() {
        let nothing_passed = detail(
            "now",
            true,
            Some(vec![domain(
                QualityDomain::Privacy,
                DomainVerdict::NotEvaluated,
                0,
                0,
            )]),
        );
        let view = write(&nothing_passed, &[], None);
        assert!(
            view.lines
                .iter()
                .all(|l| l.topic != SummaryTopic::NoneFailed)
        );
    }

    #[test]
    fn a_changed_verdict_is_reported_between_complete_runs_and_an_unchanged_one_is_not() {
        let before = detail(
            "before",
            true,
            Some(vec![
                domain(QualityDomain::SurfaceSecurity, DomainVerdict::Pass, 0, 0),
                domain(QualityDomain::Privacy, DomainVerdict::Pass, 0, 0),
            ]),
        );
        let now = detail(
            "now",
            true,
            Some(vec![
                domain(QualityDomain::SurfaceSecurity, DomainVerdict::Fail, 2, 0),
                domain(QualityDomain::Privacy, DomainVerdict::Pass, 0, 0),
            ]),
        );
        let view = write(&now, &[], Some(&before));
        let change: Vec<_> = view
            .lines
            .iter()
            .filter(|l| l.topic == SummaryTopic::Change)
            .collect();
        assert_eq!(change.len(), 1);
        assert_eq!(
            change[0].text,
            "Surface Security changed from passed to failed since the previous comparable run."
        );
        assert_eq!(
            change[0].fact,
            "Surface Security: Passed in run before, Failed in run now"
        );
    }

    #[test]
    fn a_partial_crawl_in_either_run_gives_no_direction_of_change() {
        let verdicts = || {
            Some(vec![domain(
                QualityDomain::SurfaceSecurity,
                DomainVerdict::Pass,
                0,
                0,
            )])
        };
        let complete = detail("a", true, verdicts());
        let partial = detail("b", false, verdicts());
        for (now, before) in [(&partial, &complete), (&complete, &partial)] {
            let view = write(now, &[], Some(before));
            assert!(
                view.lines
                    .iter()
                    .any(|l| l.topic == SummaryTopic::ChangeNotReported)
            );
            assert!(view.lines.iter().all(|l| l.topic != SummaryTopic::Change));
        }
        // Without verdicts in the previous run there is nothing to compare, and nothing is said.
        let bare = detail("c", true, None);
        let view = write(&complete, &[], Some(&bare));
        assert!(view.lines.iter().all(|l| {
            l.topic != SummaryTopic::Change && l.topic != SummaryTopic::ChangeNotReported
        }));
    }

    #[test]
    fn the_theme_to_start_with_ignores_waived_findings_and_is_absent_without_findings() {
        let d = detail("now", true, Some(Vec::new()));
        let findings = [
            finding(Theme::SecurityHeaders, "a", Severity::Critical, true),
            finding(Theme::Cookies, "a", Severity::Medium, false),
        ];
        let view = write(&d, &findings, None);
        assert_eq!(
            texts(&view),
            ["Start with cookies: 1 finding, the worst of medium severity, on 1 page."]
        );
        let waived_only = [finding(Theme::Cookies, "a", Severity::High, true)];
        assert_eq!(write(&d, &waived_only, None).lines.len(), 0);
        assert_eq!(write(&d, &[], None).lines.len(), 0);
    }

    #[test]
    fn truncated_findings_are_said_before_any_count_is_trusted() {
        let d = detail("now", true, Some(Vec::new()));
        let findings = [finding(Theme::Cookies, "a", Severity::Low, false)];
        let view = compose(&SummaryFacts {
            detail: &d,
            findings: &findings,
            findings_truncated: true,
            previous: None,
        });
        assert_eq!(view.lines[0].topic, SummaryTopic::TruncatedFindings);
    }

    #[test]
    fn the_same_facts_give_the_same_lines_and_no_line_calls_the_product_healthy_safe_or_compliant()
    {
        let verdicts = |verdict| {
            Some(
                QualityDomain::ALL
                    .into_iter()
                    .map(|d| domain(d, verdict, 1, 1))
                    .collect(),
            )
        };
        for verdict in [
            DomainVerdict::Pass,
            DomainVerdict::Fail,
            DomainVerdict::InsufficientEvidence,
            DomainVerdict::NotApplicable,
            DomainVerdict::Waived,
            DomainVerdict::NotEvaluated,
            DomainVerdict::ExecutionError,
        ] {
            for complete in [true, false] {
                let d = detail("now", complete, verdicts(verdict));
                let p = detail("before", true, verdicts(DomainVerdict::Pass));
                let findings = [finding(Theme::Cookies, "a", Severity::Low, false)];
                let view = write(&d, &findings, Some(&p));
                assert_eq!(view, write(&d, &findings, Some(&p)));
                for l in &view.lines {
                    let said = format!("{} {}", l.text, l.fact).to_lowercase();
                    for word in ["healthy", "safe", "compliant", "secure"] {
                        assert!(!said.contains(word), "{word} in {said}");
                    }
                }
            }
        }
    }
}
