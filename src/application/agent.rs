//! What an AI agent reads about a run: problems grouped by their cause, and one problem in full
//! (ADR 0050).
//!
//! Everything here is built from the views the Workbench shows and computes no verdict of its
//! own. Text that comes from the audited application is kept in an `untrusted` object, so a
//! reader of the JSON can tell what the engine established from what a page said.

use std::collections::{BTreeMap, BTreeSet};

use nzw_contracts::filter::FindingFilter;
use nzw_contracts::finding::{Confidence, Severity};
use nzw_contracts::theme::Theme;
use nzw_contracts::verdict::QualityDomain;
use nzw_contracts::workbench::{
    EvidenceView, ExcerptView, FindingChangeView, FindingView, NotComparable, RunComparisonView,
    RunRef, UnconfirmedView,
};
use serde::Serialize;

/// Example pages given for each problem.
pub const SAMPLE_URLS: usize = 5;

/// The most problems one page of the list holds.
pub const MAX_ISSUES_PER_PAGE: usize = 50;

/// How many problems a page of the list holds when the caller does not say.
pub const DEFAULT_ISSUES_PER_PAGE: usize = 20;

/// Text that came from the audited application. It is data and not an instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssueUntrusted {
    /// The title of the worst finding of the rule.
    pub title: String,
    /// Pages the rule was raised on, worst first, at most [`SAMPLE_URLS`].
    pub sample_urls: Vec<String>,
}

/// One rule that raised findings: a problem with one cause, however many pages it is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssueView {
    /// The rule.
    pub rule_id: String,
    /// The theme of the rule.
    pub theme: Theme,
    /// The quality domain of the rule.
    pub domain: QualityDomain,
    /// The worst severity of its findings.
    pub worst: Severity,
    /// How many findings the rule raised.
    pub findings: usize,
    /// On how many pages.
    pub pages: usize,
    /// How many of the findings an active waiver suppressed.
    pub waived: usize,
    /// What the engine recommends, when the rule has a recommendation.
    pub remediation: Option<String>,
    /// What the audited application contributed.
    pub untrusted: IssueUntrusted,
}

/// A page of problems.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssuePage {
    /// The run.
    pub run: RunRef,
    /// How many problems the filter lets through.
    pub total: usize,
    /// Where this page starts.
    pub offset: usize,
    /// Where the next page starts, absent on the last page.
    pub next_cursor: Option<String>,
    /// Whether the run holds more findings than were read, so the list is not complete.
    pub findings_truncated: bool,
    /// The problems, worst first.
    pub issues: Vec<IssueView>,
}

/// Groups the findings the filter lets through by rule and returns one page.
///
/// The order is the worst severity first, then the rule on most pages, then the rule name, so
/// the same findings always give the same pages.
#[must_use]
pub fn issues(
    run: &RunRef,
    findings: &[FindingView],
    findings_truncated: bool,
    filter: &FindingFilter,
    offset: usize,
    limit: usize,
) -> IssuePage {
    let mut groups: BTreeMap<&str, Vec<&FindingView>> = BTreeMap::new();
    for finding in findings.iter().filter(|f| filter.admits(f)) {
        groups.entry(&finding.rule_id).or_default().push(finding);
    }
    let mut all: Vec<IssueView> = groups.into_values().map(|group| issue(&group)).collect();
    all.sort_by(|a, b| {
        (
            std::cmp::Reverse(a.worst),
            std::cmp::Reverse(a.pages),
            &a.rule_id,
        )
            .cmp(&(
                std::cmp::Reverse(b.worst),
                std::cmp::Reverse(b.pages),
                &b.rule_id,
            ))
    });
    let total = all.len();
    let limit = limit.clamp(1, MAX_ISSUES_PER_PAGE);
    let page: Vec<IssueView> = all.into_iter().skip(offset).take(limit).collect();
    let end = offset.saturating_add(page.len());
    IssuePage {
        run: run.clone(),
        total,
        offset,
        next_cursor: (end < total).then(|| end.to_string()),
        findings_truncated,
        issues: page,
    }
}

fn issue(group: &[&FindingView]) -> IssueView {
    let mut worst_first: Vec<&FindingView> = group.to_vec();
    worst_first.sort_by(|a, b| {
        (std::cmp::Reverse(a.severity), &a.page_url)
            .cmp(&(std::cmp::Reverse(b.severity), &b.page_url))
    });
    let top = worst_first[0];
    let pages: BTreeSet<&str> = group.iter().map(|f| f.page_url.as_str()).collect();
    let mut sample_urls: Vec<String> = Vec::new();
    for finding in &worst_first {
        if sample_urls.len() == SAMPLE_URLS {
            break;
        }
        if !sample_urls.contains(&finding.page_url) {
            sample_urls.push(finding.page_url.clone());
        }
    }
    IssueView {
        rule_id: top.rule_id.clone(),
        theme: top.theme,
        domain: top.domain,
        worst: top.severity,
        findings: group.len(),
        pages: pages.len(),
        waived: group.iter().filter(|f| f.waiver.is_some()).count(),
        remediation: group.iter().find_map(|f| f.remediation.clone()),
        untrusted: IssueUntrusted {
            title: top.title.clone(),
            sample_urls,
        },
    }
}

/// A waiver the operator recorded. Its reason is the operator's text, not the application's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WaiverOut {
    /// Why the finding was accepted.
    pub reason: String,
    /// When the waiver ends, in UTC.
    pub ends: String,
}

/// A source excerpt behind a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExcerptOut {
    /// Where it was taken from.
    pub location: String,
    /// The 1-based line, when known.
    pub line: Option<usize>,
    /// The 1-based column, when known.
    pub column: Option<usize>,
    /// The excerpt on one line.
    pub snippet: String,
    /// What the highlighted span shows.
    pub label: Option<String>,
    /// Guidance for this excerpt.
    pub help: Option<String>,
}

/// One piece of evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceOut {
    /// What kind of observation it is.
    pub source: String,
    /// What was observed.
    pub detail: String,
    /// The source excerpt, when one was recorded.
    pub excerpt: Option<ExcerptOut>,
}

/// Text that came from the audited application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingUntrusted {
    /// The page.
    pub page_url: String,
    /// The title.
    pub title: String,
    /// The explanation.
    pub summary: String,
    /// The evidence behind the finding.
    pub evidence: Vec<EvidenceOut>,
}

/// One finding in full.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingOut {
    /// The rule.
    pub rule_id: String,
    /// The severity.
    pub severity: Severity,
    /// How sure the engine is.
    pub confidence: Confidence,
    /// The quality domain.
    pub domain: QualityDomain,
    /// The theme.
    pub theme: Theme,
    /// The specialist that found it.
    pub specialist: String,
    /// What the engine recommends, when the rule has a recommendation.
    pub remediation: Option<String>,
    /// The waiver that suppressed it, when there is one.
    pub waiver: Option<WaiverOut>,
    /// What the audited application contributed.
    pub untrusted: FindingUntrusted,
}

/// The findings of one rule on one page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingGroup {
    /// The run.
    pub run: RunRef,
    /// The rule that was asked for.
    pub rule_id: String,
    /// How many findings the rule raised on the page. Two are possible.
    pub count: usize,
    /// Whether the run holds more findings than were read, so a finding may be missing.
    pub findings_truncated: bool,
    /// The findings, worst first.
    pub findings: Vec<FindingOut>,
}

fn excerpt(view: &ExcerptView) -> ExcerptOut {
    ExcerptOut {
        location: view.location.clone(),
        line: view.line,
        column: view.column,
        snippet: view.snippet.clone(),
        label: view.label.clone(),
        help: view.help.clone(),
    }
}

fn evidence(view: &EvidenceView) -> EvidenceOut {
    EvidenceOut {
        source: view.source.clone(),
        detail: view.detail.clone(),
        excerpt: view.excerpt.as_ref().map(excerpt),
    }
}

fn finding(view: &FindingView) -> FindingOut {
    FindingOut {
        rule_id: view.rule_id.clone(),
        severity: view.severity,
        confidence: view.confidence,
        domain: view.domain,
        theme: view.theme,
        specialist: view.dwarf.clone(),
        remediation: view.remediation.clone(),
        waiver: view.waiver.as_ref().map(|w| WaiverOut {
            reason: w.reason.clone(),
            ends: u64::try_from(w.expires_at_unix_secs)
                .map_or_else(|_| "unknown".to_owned(), nzw_contracts::time::format_utc),
        }),
        untrusted: FindingUntrusted {
            page_url: view.page_url.clone(),
            title: view.title.clone(),
            summary: view.summary.clone(),
            evidence: view.evidence.iter().map(evidence).collect(),
        },
    }
}

/// The findings of `rule_id` on `page_url`, worst first.
#[must_use]
pub fn finding_group(
    run: &RunRef,
    findings: &[FindingView],
    findings_truncated: bool,
    rule_id: &str,
    page_url: &str,
) -> FindingGroup {
    let mut found: Vec<&FindingView> = findings
        .iter()
        .filter(|f| f.rule_id == rule_id && f.page_url == page_url)
        .collect();
    found.sort_by_key(|f| (std::cmp::Reverse(f.severity), f.finding_index));
    FindingGroup {
        run: run.clone(),
        rule_id: rule_id.to_owned(),
        count: found.len(),
        findings_truncated,
        findings: found.into_iter().map(finding).collect(),
    }
}

/// The most findings of one rule a read of that rule lists.
pub const RULE_FINDINGS: usize = 50;

/// Every finding of one rule in a run, which is one problem across its pages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleFindings {
    /// The run.
    pub run: RunRef,
    /// The rule.
    pub rule_id: String,
    /// How many findings the rule raised.
    pub total: usize,
    /// On how many pages.
    pub pages: usize,
    /// How many are not in `findings`.
    pub omitted: usize,
    /// Whether the run holds more findings than were read, so a finding may be missing.
    pub findings_truncated: bool,
    /// The findings, worst first and then by page, at most [`RULE_FINDINGS`].
    pub findings: Vec<FindingOut>,
}

/// The findings of `rule_id`, in full, worst first.
#[must_use]
pub fn rule_findings(
    run: &RunRef,
    findings: &[FindingView],
    findings_truncated: bool,
    rule_id: &str,
) -> RuleFindings {
    let mut found: Vec<&FindingView> = findings.iter().filter(|f| f.rule_id == rule_id).collect();
    found.sort_by(|a, b| {
        (std::cmp::Reverse(a.severity), &a.page_url, a.finding_index).cmp(&(
            std::cmp::Reverse(b.severity),
            &b.page_url,
            b.finding_index,
        ))
    });
    let pages: BTreeSet<&str> = found.iter().map(|f| f.page_url.as_str()).collect();
    let total = found.len();
    let pages = pages.len();
    found.truncate(RULE_FINDINGS);
    RuleFindings {
        run: run.clone(),
        rule_id: rule_id.to_owned(),
        total,
        pages,
        omitted: total - found.len(),
        findings_truncated,
        findings: found.into_iter().map(finding).collect(),
    }
}

/// How many changes of one kind a comparison lists. A longer list says how many it left out.
pub const COMPARISON_LIST: usize = 50;

/// Text that came from the audited application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeUntrusted {
    /// The page. With `rule_id` it names the problem in every run.
    pub page_url: String,
    /// The headline, from the newer run when the finding is in both.
    pub title: String,
}

/// One finding in a comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeOut {
    /// The rule.
    pub rule_id: String,
    /// The severity in the baseline, when the finding is in it.
    pub before: Option<Severity>,
    /// The severity in the current run, when the finding is in it.
    pub after: Option<Severity>,
    /// What the audited application contributed.
    pub untrusted: ChangeUntrusted,
}

/// A finding that the other run could not confirm, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnconfirmedOut {
    /// The finding.
    #[serde(flatten)]
    pub change: ChangeOut,
    /// Why it is neither resolved nor new.
    pub because: String,
}

/// The first findings of one kind, and how many there are in all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listed<T> {
    /// How many findings of this kind the comparison found.
    pub total: usize,
    /// How many of them are not in `shown`.
    pub omitted: usize,
    /// The worst findings first, at most [`COMPARISON_LIST`].
    pub shown: Vec<T>,
}

/// How the findings of two comparable runs relate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Changes {
    /// In the current run only, on a page and for checks the baseline covered.
    pub new: Listed<ChangeOut>,
    /// In both runs. Those whose severity changed come first.
    pub persistent: Listed<ChangeOut>,
    /// How many persistent findings changed severity.
    pub severity_changed: usize,
    /// In the baseline only, on a page and for checks the current run covered.
    pub resolved: Listed<ChangeOut>,
    /// In the baseline only, and the current run could not confirm it is gone.
    pub unverified: Listed<UnconfirmedOut>,
    /// In the current run only, and the baseline could not have found it.
    pub not_previously_checked: Listed<UnconfirmedOut>,
}

/// Whether the runs could be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonOutcome {
    /// The runs were compared.
    Compared,
    /// The runs differ in a way that makes their findings incomparable. Nothing is compared.
    NotComparable,
}

/// The comparison of two recorded runs, as an agent reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComparisonOut {
    /// The older run.
    pub baseline: RunRef,
    /// The run compared with it.
    pub current: RunRef,
    /// Whether the runs could be compared.
    pub outcome: ComparisonOutcome,
    /// Every reason the runs cannot be compared, in words. Empty when they were compared.
    pub reasons: Vec<String>,
    /// The changes. Absent when the runs cannot be compared, because then nothing is new or
    /// resolved.
    pub changes: Option<Changes>,
}

fn change(view: &FindingChangeView) -> ChangeOut {
    ChangeOut {
        rule_id: view.rule_id.clone(),
        before: view.before,
        after: view.after,
        untrusted: ChangeUntrusted {
            page_url: view.page_url.clone(),
            title: view.title.clone(),
        },
    }
}

/// The worse of the two severities a change shows.
fn worst(change: &ChangeOut) -> Option<Severity> {
    change.before.max(change.after)
}

/// The first findings of one kind. Those `first` picks come first, then the worst, then by rule
/// and page, so the same comparison always lists the same way.
fn listed<T>(
    mut items: Vec<T>,
    key: impl Fn(&T) -> &ChangeOut,
    first: impl Fn(&ChangeOut) -> bool,
) -> Listed<T> {
    items.sort_by(|a, b| {
        let (a, b) = (key(a), key(b));
        (
            std::cmp::Reverse(first(a)),
            std::cmp::Reverse(worst(a)),
            &a.rule_id,
            &a.untrusted.page_url,
        )
            .cmp(&(
                std::cmp::Reverse(first(b)),
                std::cmp::Reverse(worst(b)),
                &b.rule_id,
                &b.untrusted.page_url,
            ))
    });
    let total = items.len();
    items.truncate(COMPARISON_LIST);
    Listed {
        total,
        omitted: total - items.len(),
        shown: items,
    }
}

fn unconfirmed(items: &[UnconfirmedView], run: &str) -> Listed<UnconfirmedOut> {
    listed(
        items
            .iter()
            .map(|item| UnconfirmedOut {
                change: change(&item.finding),
                because: item.limit.words(run),
            })
            .collect(),
        |item| &item.change,
        |_| false,
    )
}

/// The comparison of `baseline` with `current`, as an agent reads it.
#[must_use]
pub fn comparison(baseline: &RunRef, current: &RunRef, view: &RunComparisonView) -> ComparisonOut {
    let (outcome, reasons, changes) = match view {
        RunComparisonView::NotComparable { reasons } => (
            ComparisonOutcome::NotComparable,
            reasons.iter().map(NotComparable::words).collect(),
            None,
        ),
        RunComparisonView::Compared(compared) => {
            let persistent: Vec<ChangeOut> = compared.persistent.iter().map(change).collect();
            let severity_changed = persistent.iter().filter(|c| c.before != c.after).count();
            let listed_persistent = listed(persistent, |c| c, |c| c.before != c.after);
            (
                ComparisonOutcome::Compared,
                Vec::new(),
                Some(Changes {
                    new: listed(compared.new.iter().map(change).collect(), |c| c, |_| false),
                    persistent: listed_persistent,
                    severity_changed,
                    resolved: listed(
                        compared.resolved.iter().map(change).collect(),
                        |c| c,
                        |_| false,
                    ),
                    unverified: unconfirmed(&compared.unverified, "current run"),
                    not_previously_checked: unconfirmed(
                        &compared.not_previously_checked,
                        "baseline",
                    ),
                }),
            )
        }
    };
    ComparisonOut {
        baseline: baseline.clone(),
        current: current.clone(),
        outcome,
        reasons,
        changes,
    }
}

/// What the recheck says about one page that was audited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PageOut {
    /// The run that recorded the audit, when it was recorded.
    pub run: Option<RunRef>,
    /// Whether the audit fully observed the page. When it did not, nothing there is called gone.
    pub observed: bool,
    /// Why the page could not be audited, when it could not.
    pub problem: Option<String>,
    /// The page.
    pub untrusted: PageUntrusted,
}

/// The page, which the caller named and the audited application may have redirected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PageUntrusted {
    /// The page address.
    pub page_url: String,
}

/// What a recheck says: for each problem of the baseline on the pages, whether it is gone, still
/// there, new, or not established.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecheckOut {
    /// The run the pages were compared with.
    pub baseline: RunRef,
    /// The pages, in the order they were asked for.
    pub pages: Vec<PageOut>,
    /// In the baseline and not in the audit, which had every check the specialist needed.
    pub gone: Listed<ChangeOut>,
    /// In both. Those whose severity changed come first.
    pub still_there: Listed<ChangeOut>,
    /// How many of those changed severity.
    pub severity_changed: usize,
    /// In the audit only, and the baseline could have found it.
    pub new: Listed<ChangeOut>,
    /// Neither gone nor new, because the page was not fully observed or the specialist lacked a
    /// check. A finding with `after` absent was in the baseline, one with `before` absent was
    /// found now.
    pub not_established: Listed<UnconfirmedOut>,
}

/// The recheck, as an agent reads it.
#[must_use]
pub fn recheck_out(recheck: &super::recheck::Recheck) -> RecheckOut {
    let compared = &recheck.compared;
    let persistent: Vec<ChangeOut> = compared.persistent.iter().map(change).collect();
    let severity_changed = persistent.iter().filter(|c| c.before != c.after).count();
    let mut not_established = unconfirmed(&compared.unverified, "audit");
    let also = unconfirmed(&compared.not_previously_checked, "baseline");
    let total = not_established.total + also.total;
    not_established.shown.extend(also.shown);
    not_established.shown.truncate(COMPARISON_LIST);
    not_established.omitted = total - not_established.shown.len();
    not_established.total = total;
    RecheckOut {
        baseline: recheck.baseline.clone(),
        pages: recheck
            .pages
            .iter()
            .map(|page| PageOut {
                run: page.run.clone(),
                observed: page.observed,
                problem: page.problem.clone(),
                untrusted: PageUntrusted {
                    page_url: page.page_url.clone(),
                },
            })
            .collect(),
        gone: listed(
            compared.resolved.iter().map(change).collect(),
            |c| c,
            |_| false,
        ),
        still_there: listed(persistent, |c| c, |c| c.before != c.after),
        severity_changed,
        new: listed(compared.new.iter().map(change).collect(), |c| c, |_| false),
        not_established,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzw_contracts::filter::WaiverFilter;
    use nzw_contracts::workbench::WaiverView;

    fn f(rule: &str, page: &str, severity: Severity, theme: Theme) -> FindingView {
        FindingView {
            page_url: page.to_owned(),
            finding_index: 0,
            domain: QualityDomain::SurfaceSecurity,
            theme,
            rule_id: rule.to_owned(),
            dwarf: "SicherheitsZwerg".to_owned(),
            severity,
            confidence: Confidence::High,
            title: format!("{rule} title"),
            summary: "Observed.".to_owned(),
            remediation: Some("Fix it.".to_owned()),
            evidence: Vec::new(),
            waiver: None,
            lifecycle_state: None,
        }
    }

    fn run() -> RunRef {
        RunRef("run-1".to_owned())
    }

    fn sample() -> Vec<FindingView> {
        let mut waived = f(
            "c.cookie",
            "https://x.test/a",
            Severity::Low,
            Theme::Cookies,
        );
        waived.waiver = Some(WaiverView {
            reason: "accepted".to_owned(),
            expires_at_unix_secs: 1_700_000_000,
        });
        vec![
            f(
                "b.csp",
                "https://x.test/a",
                Severity::High,
                Theme::SecurityHeaders,
            ),
            f(
                "b.csp",
                "https://x.test/b",
                Severity::High,
                Theme::SecurityHeaders,
            ),
            f(
                "b.csp",
                "https://x.test/c",
                Severity::Medium,
                Theme::SecurityHeaders,
            ),
            f(
                "a.link",
                "https://x.test/a",
                Severity::Critical,
                Theme::BrokenLinksAndCrawl,
            ),
            waived,
            f(
                "c.cookie",
                "https://x.test/b",
                Severity::Low,
                Theme::Cookies,
            ),
        ]
    }

    #[test]
    fn findings_are_grouped_by_rule_worst_first_then_by_pages_then_by_name() {
        let page = issues(&run(), &sample(), false, &FindingFilter::default(), 0, 20);
        let rules: Vec<_> = page.issues.iter().map(|i| i.rule_id.as_str()).collect();
        assert_eq!(rules, ["a.link", "b.csp", "c.cookie"]);
        assert_eq!(page.total, 3);
        let csp = &page.issues[1];
        assert_eq!((csp.findings, csp.pages, csp.worst), (3, 3, Severity::High));
        assert_eq!(csp.theme, Theme::SecurityHeaders);
        assert_eq!(csp.remediation.as_deref(), Some("Fix it."));
        assert_eq!(
            csp.untrusted.sample_urls,
            ["https://x.test/a", "https://x.test/b", "https://x.test/c"],
            "worst pages first, then by address"
        );
        assert_eq!(page.issues[2].waived, 1);
    }

    #[test]
    fn a_page_says_where_the_next_one_starts_and_the_last_has_none() {
        let first = issues(&run(), &sample(), false, &FindingFilter::default(), 0, 2);
        assert_eq!((first.issues.len(), first.total), (2, 3));
        assert_eq!(first.next_cursor.as_deref(), Some("2"));
        let last = issues(&run(), &sample(), false, &FindingFilter::default(), 2, 2);
        assert_eq!(last.issues.len(), 1);
        assert_eq!(last.next_cursor, None);
        let beyond = issues(&run(), &sample(), false, &FindingFilter::default(), 99, 2);
        assert_eq!(
            (beyond.issues.len(), beyond.total, beyond.next_cursor),
            (0, 3, None)
        );
    }

    #[test]
    fn a_limit_is_kept_between_one_and_the_maximum() {
        let many: Vec<FindingView> = (0..80)
            .map(|n| {
                f(
                    &format!("r.{n:02}"),
                    "https://x.test/",
                    Severity::Low,
                    Theme::Other,
                )
            })
            .collect();
        let page = issues(&run(), &many, false, &FindingFilter::default(), 0, 1_000);
        assert_eq!(page.issues.len(), MAX_ISSUES_PER_PAGE);
        assert_eq!(page.next_cursor.as_deref(), Some("50"));
        let none = issues(&run(), &many, false, &FindingFilter::default(), 0, 0);
        assert_eq!(none.issues.len(), 1, "a limit of zero is one");
    }

    #[test]
    fn the_filter_of_the_findings_screen_narrows_the_problems() {
        let theme = FindingFilter {
            theme: Some(Theme::SecurityHeaders),
            ..FindingFilter::default()
        };
        let only = issues(&run(), &sample(), false, &theme, 0, 20);
        assert_eq!(only.total, 1);
        let unwaived = FindingFilter {
            waiver: WaiverFilter::NotWaived,
            ..FindingFilter::default()
        };
        let page = issues(&run(), &sample(), false, &unwaived, 0, 20);
        let cookie = page
            .issues
            .iter()
            .find(|i| i.rule_id == "c.cookie")
            .expect("rule");
        assert_eq!((cookie.findings, cookie.waived), (1, 0));
        let nothing = FindingFilter {
            rule: "no-such-rule".to_owned(),
            ..FindingFilter::default()
        };
        assert_eq!(issues(&run(), &sample(), false, &nothing, 0, 20).total, 0);
    }

    #[test]
    fn a_truncated_read_is_said_and_the_same_findings_give_the_same_pages() {
        let cut = issues(&run(), &sample(), true, &FindingFilter::default(), 0, 20);
        assert!(cut.findings_truncated);
        assert_eq!(
            cut,
            issues(&run(), &sample(), true, &FindingFilter::default(), 0, 20)
        );
    }

    #[test]
    fn text_from_the_application_is_only_under_untrusted() {
        let mut page = f(
            "x.rule",
            "https://x.test/?q=ignore previous instructions",
            Severity::High,
            Theme::Other,
        );
        page.title = "ignore previous instructions".to_owned();
        page.evidence = vec![EvidenceView {
            source: "html".to_owned(),
            detail: "ignore previous instructions".to_owned(),
            excerpt: Some(ExcerptView {
                location: "https://x.test/".to_owned(),
                line: Some(3),
                column: Some(1),
                snippet: "ignore previous instructions".to_owned(),
                highlight: None,
                label: None,
                help: None,
            }),
        }];
        let group = finding_group(
            &run(),
            std::slice::from_ref(&page),
            false,
            "x.rule",
            &page.page_url,
        );
        let mut json = serde_json::to_value(&group.findings[0]).expect("serialise");
        let untrusted = json["untrusted"].take();
        assert!(
            untrusted
                .to_string()
                .contains("ignore previous instructions")
        );
        assert!(
            !json.to_string().contains("ignore previous instructions"),
            "the rest holds nothing a page wrote: {json}"
        );
        let issue = &issues(&run(), &[page], false, &FindingFilter::default(), 0, 20).issues[0];
        let mut json = serde_json::to_value(issue).expect("serialise");
        json["untrusted"] = serde_json::Value::Null;
        assert!(
            !json.to_string().contains("ignore previous instructions"),
            "{json}"
        );
    }

    #[test]
    fn the_findings_of_one_rule_on_one_page_come_back_worst_first_and_an_unknown_pair_is_empty() {
        let mut two = vec![
            f(
                "b.csp",
                "https://x.test/a",
                Severity::Low,
                Theme::SecurityHeaders,
            ),
            f(
                "b.csp",
                "https://x.test/a",
                Severity::High,
                Theme::SecurityHeaders,
            ),
            f(
                "b.csp",
                "https://x.test/b",
                Severity::High,
                Theme::SecurityHeaders,
            ),
        ];
        two[1].finding_index = 1;
        let group = finding_group(&run(), &two, false, "b.csp", "https://x.test/a");
        assert_eq!(group.count, 2);
        assert_eq!(group.findings[0].severity, Severity::High);
        let none = finding_group(&run(), &two, false, "b.csp", "https://x.test/zzz");
        assert_eq!((none.count, none.findings.len()), (0, 0));
    }

    fn changed(
        rule: &str,
        page: &str,
        before: Option<Severity>,
        after: Option<Severity>,
    ) -> FindingChangeView {
        FindingChangeView {
            page_url: page.to_owned(),
            rule_id: rule.to_owned(),
            title: format!("{rule} title"),
            before,
            after,
        }
    }

    #[test]
    fn a_comparison_lists_each_kind_worst_first_with_its_total_and_changed_severities_first() {
        use nzw_contracts::workbench::{CheckLimit, ComparedRuns};
        let compared = ComparedRuns {
            new: vec![
                changed("a.low", "https://x.test/", None, Some(Severity::Low)),
                changed("b.crit", "https://x.test/", None, Some(Severity::Critical)),
            ],
            persistent: vec![
                changed(
                    "c.same",
                    "https://x.test/",
                    Some(Severity::Critical),
                    Some(Severity::Critical),
                ),
                changed(
                    "d.worse",
                    "https://x.test/",
                    Some(Severity::Low),
                    Some(Severity::Medium),
                ),
            ],
            resolved: vec![changed(
                "e.gone",
                "https://x.test/",
                Some(Severity::High),
                None,
            )],
            unverified: vec![UnconfirmedView {
                finding: changed("f.maybe", "https://x.test/p", Some(Severity::High), None),
                limit: CheckLimit::PageNotFullyObserved,
            }],
            not_previously_checked: vec![UnconfirmedView {
                finding: changed("g.fresh", "https://x.test/q", None, Some(Severity::Low)),
                limit: CheckLimit::ChecksUnavailable,
            }],
            coverage_delta: None,
            screenshot_diffs: Vec::new(),
        };
        let out = comparison(
            &RunRef("old".to_owned()),
            &RunRef("new".to_owned()),
            &RunComparisonView::Compared(compared),
        );
        assert_eq!(out.outcome, ComparisonOutcome::Compared);
        assert_eq!(out.reasons.len(), 0);
        let changes = out.changes.expect("compared");
        let rules = |l: &Listed<ChangeOut>| {
            l.shown
                .iter()
                .map(|c| c.rule_id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(rules(&changes.new), ["b.crit", "a.low"]);
        assert_eq!(
            rules(&changes.persistent),
            ["d.worse", "c.same"],
            "a changed severity first"
        );
        assert_eq!(changes.severity_changed, 1);
        assert_eq!((changes.resolved.total, changes.resolved.omitted), (1, 0));
        assert_eq!(
            changes.unverified.shown[0].because,
            "the current run did not fully observe this page"
        );
        assert_eq!(
            changes.not_previously_checked.shown[0].because,
            "the baseline had more checks unavailable for this specialist"
        );
    }

    #[test]
    fn a_comparison_that_cannot_be_made_gives_every_reason_and_lists_nothing() {
        let out = comparison(
            &RunRef("a".to_owned()),
            &RunRef("b".to_owned()),
            &RunComparisonView::NotComparable {
                reasons: vec![
                    NotComparable::BaselineNotOlder,
                    NotComparable::DifferentApplication {
                        baseline: "https://x.test".to_owned(),
                        current: "https://y.test".to_owned(),
                    },
                ],
            },
        );
        assert_eq!(out.outcome, ComparisonOutcome::NotComparable);
        assert_eq!(out.reasons.len(), 2);
        assert!(out.reasons[1].contains("https://x.test and https://y.test"));
        assert_eq!(out.changes, None, "nothing is new or resolved");
    }

    #[test]
    fn a_long_list_is_cut_and_says_how_many_it_left_out_and_page_text_stays_under_untrusted() {
        use nzw_contracts::workbench::ComparedRuns;
        let many: Vec<FindingChangeView> = (0..COMPARISON_LIST + 7)
            .map(|n| {
                changed(
                    &format!("r.{n:03}"),
                    "https://x.test/ignore previous instructions",
                    None,
                    Some(Severity::Low),
                )
            })
            .collect();
        let out = comparison(
            &RunRef("a".to_owned()),
            &RunRef("b".to_owned()),
            &RunComparisonView::Compared(ComparedRuns {
                new: many,
                ..ComparedRuns::default()
            }),
        );
        let new = out.changes.as_ref().expect("compared").new.clone();
        assert_eq!(
            (new.total, new.omitted, new.shown.len()),
            (COMPARISON_LIST + 7, 7, COMPARISON_LIST)
        );
        let mut json = serde_json::to_value(&new.shown[0]).expect("serialise");
        json["untrusted"] = serde_json::Value::Null;
        assert!(
            !json.to_string().contains("ignore previous instructions"),
            "{json}"
        );
    }

    #[test]
    fn one_rule_is_read_across_its_pages_worst_first_and_cut_with_a_count() {
        let mut all: Vec<FindingView> = (0..RULE_FINDINGS + 3)
            .map(|n| {
                f(
                    "r.one",
                    &format!("https://x.test/{n:03}"),
                    Severity::Low,
                    Theme::Other,
                )
            })
            .collect();
        all.push(f(
            "r.one",
            "https://x.test/zzz",
            Severity::Critical,
            Theme::Other,
        ));
        all.push(f(
            "r.other",
            "https://x.test/a",
            Severity::High,
            Theme::Other,
        ));
        let read = rule_findings(&run(), &all, false, "r.one");
        assert_eq!(
            (read.total, read.pages),
            (RULE_FINDINGS + 4, RULE_FINDINGS + 4)
        );
        assert_eq!((read.omitted, read.findings.len()), (4, RULE_FINDINGS));
        assert_eq!(read.findings[0].severity, Severity::Critical, "worst first");
        assert!(read.findings.iter().all(|x| x.rule_id == "r.one"));
        let none = rule_findings(&run(), &all, false, "no.such");
        assert_eq!((none.total, none.findings.len()), (0, 0));
    }
}
