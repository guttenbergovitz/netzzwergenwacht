//! Comparison of two recorded runs.
//!
//! A finding that is in one run and not in the other is only news when the other run could have
//! found it. A run that crawled fewer pages, a page that was not fully acquired and a specialist
//! whose checks lacked evidence all make an absent finding unconfirmed, not resolved. The rules
//! here keep those cases apart from the ones that are real, and they refuse to compare runs whose
//! application, seed or crawl bounds differ, because their findings would differ for that reason.

use std::collections::{BTreeMap, BTreeSet};

use nzw_contracts::workbench::{
    CheckLimit, ComparedRuns, CrawlBounds, FindingChangeView, NotComparable, RunComparisonView,
    UnconfirmedView,
};

use crate::brigade::DwarfId;
use crate::evidence_store::{StoredComparisonBasis, StoredFinding};

/// What decides whether two runs audited the same thing the same way.
pub(super) struct AuditIdentity<'a> {
    pub application: &'a str,
    pub seed: &'a str,
    pub bounds: CrawlBounds,
}

/// How the audits differ, in the order a reader would look for it: the application, then the
/// seed, then the crawl bounds. Empty when they audited the same thing the same way.
pub(super) fn identity_reasons(
    baseline: &AuditIdentity<'_>,
    current: &AuditIdentity<'_>,
) -> Vec<NotComparable> {
    let mut reasons = Vec::new();
    if baseline.application != current.application {
        reasons.push(NotComparable::DifferentApplication {
            baseline: baseline.application.to_owned(),
            current: current.application.to_owned(),
        });
    }
    if baseline.seed != current.seed {
        reasons.push(NotComparable::DifferentSeed {
            baseline: baseline.seed.to_owned(),
            current: current.seed.to_owned(),
        });
    }
    if baseline.bounds != current.bounds {
        reasons.push(NotComparable::DifferentBounds {
            baseline: baseline.bounds,
            current: current.bounds,
        });
    }
    reasons
}

fn identity(basis: &StoredComparisonBasis) -> AuditIdentity<'_> {
    AuditIdentity {
        application: &basis.run.application,
        seed: &basis.run.seed_url,
        bounds: CrawlBounds {
            max_pages: basis.max_pages,
            max_depth: basis.max_depth,
        },
    }
}

/// Why the two runs cannot be compared, or nothing when they can.
fn obstacles(
    baseline: &StoredComparisonBasis,
    current: &StoredComparisonBasis,
) -> Vec<NotComparable> {
    if baseline.run.run_id == current.run.run_id {
        return vec![NotComparable::SameRun];
    }
    let mut reasons = Vec::new();
    if baseline.run.recorded_at_unix_secs > current.run.recorded_at_unix_secs {
        reasons.push(NotComparable::BaselineNotOlder);
    }
    reasons.extend(identity_reasons(&identity(baseline), &identity(current)));
    if baseline.cut || current.cut {
        reasons.push(NotComparable::TooLarge);
    }
    reasons
}

type Key<'a> = (&'a str, &'a str);

/// Findings by rule and page, each group in a fixed order so findings pair up the same way
/// every time.
fn grouped(findings: &[StoredFinding]) -> BTreeMap<Key<'_>, Vec<&StoredFinding>> {
    let mut groups: BTreeMap<Key<'_>, Vec<&StoredFinding>> = BTreeMap::new();
    for finding in findings {
        groups
            .entry((finding.rule_id.as_str(), finding.page_url.as_str()))
            .or_default()
            .push(finding);
    }
    for group in groups.values_mut() {
        group.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.title.cmp(&b.title))
        });
    }
    groups
}

fn change(
    finding: &StoredFinding,
    before: Option<&StoredFinding>,
    after: Option<&StoredFinding>,
) -> FindingChangeView {
    FindingChangeView {
        page_url: finding.page_url.clone(),
        rule_id: finding.rule_id.clone(),
        title: finding.title.clone(),
        before: before.map(|f| f.severity),
        after: after.map(|f| f.severity),
    }
}

fn unavailable(basis: &StoredComparisonBasis, dwarf: DwarfId) -> usize {
    basis.unavailable.get(&dwarf).copied().unwrap_or(0)
}

/// Sorts a list the way a reader scans it: the most severe first, then by rule and page.
fn order(list: &mut [FindingChangeView]) {
    list.sort_by(|a, b| {
        let worst = |c: &FindingChangeView| c.after.max(c.before);
        worst(b)
            .cmp(&worst(a))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.page_url.cmp(&b.page_url))
    });
}

fn order_unconfirmed(list: &mut [UnconfirmedView]) {
    list.sort_by(|a, b| {
        let worst = |c: &UnconfirmedView| c.finding.after.max(c.finding.before);
        worst(b)
            .cmp(&worst(a))
            .then_with(|| a.finding.rule_id.cmp(&b.finding.rule_id))
            .then_with(|| a.finding.page_url.cmp(&b.finding.page_url))
    });
}

/// Compares `current` with the older `baseline`.
///
/// A finding is identified by its rule and page. Where a rule raised several findings on a page,
/// they are paired most severe first, and the surplus on either side is new or gone.
pub(super) fn compare(
    baseline: &StoredComparisonBasis,
    current: &StoredComparisonBasis,
) -> RunComparisonView {
    let reasons = obstacles(baseline, current);
    if !reasons.is_empty() {
        return RunComparisonView::NotComparable { reasons };
    }
    RunComparisonView::Compared(classify(baseline, current, None))
}

/// Compares only the findings on `pages`, which `current` audited by itself, with the run
/// `baseline` that crawled them among others.
///
/// The two runs differ in their bounds by design, so that is not an obstacle. What changes is how
/// much is needed to call a finding gone or new. The totals of unavailable checks cover the whole
/// crawl of the baseline and one page of `current`, so they cannot be set against each other. A
/// finding is gone only when its specialist had no check lacking evidence in `current`, and new
/// only when its specialist had none in the baseline. Otherwise it is unconfirmed.
pub(super) fn compare_pages(
    baseline: &StoredComparisonBasis,
    current: &StoredComparisonBasis,
    pages: &BTreeSet<String>,
) -> ComparedRuns {
    classify(baseline, current, Some(pages))
}

fn classify(
    baseline: &StoredComparisonBasis,
    current: &StoredComparisonBasis,
    scope: Option<&BTreeSet<String>>,
) -> ComparedRuns {
    let in_scope =
        |finding: &&StoredFinding| scope.is_none_or(|pages| pages.contains(&finding.page_url));
    let before_findings: Vec<StoredFinding> =
        baseline.findings.iter().filter(in_scope).cloned().collect();
    let after_findings: Vec<StoredFinding> =
        current.findings.iter().filter(in_scope).cloned().collect();
    let _ = scope;
    // Without per-rule/per-page check rows in the evidence store, any unavailable or skipped
    // check for the finding's specialist prevents proving that this specific rule evaluated
    // cleanly—even when the dwarf total did not increase between baseline and current.
    let cannot_confirm_gone = |dwarf: DwarfId| unavailable(current, dwarf) > 0;
    let could_not_have_found = |dwarf: DwarfId| unavailable(baseline, dwarf) > 0;

    let before = grouped(&before_findings);
    let after = grouped(&after_findings);
    let keys: BTreeSet<Key<'_>> = before.keys().chain(after.keys()).copied().collect();
    let none = Vec::new();
    let mut out = ComparedRuns::default();

    for key in keys {
        let old = before.get(&key).unwrap_or(&none);
        let new = after.get(&key).unwrap_or(&none);
        let pairs = old.len().min(new.len());
        for (b, c) in old.iter().zip(new.iter()) {
            out.persistent.push(change(c, Some(b), Some(c)));
        }
        for gone in &old[pairs..] {
            let seen_now = current.observed_pages.contains(&gone.page_url);
            let finding = change(gone, Some(gone), None);
            if !seen_now {
                out.unverified.push(UnconfirmedView {
                    finding,
                    limit: CheckLimit::PageNotFullyObserved,
                });
            } else if cannot_confirm_gone(gone.dwarf_id) {
                out.unverified.push(UnconfirmedView {
                    finding,
                    limit: CheckLimit::ChecksUnavailable,
                });
            } else {
                out.resolved.push(finding);
            }
        }
        for added in &new[pairs..] {
            let seen_before = baseline.observed_pages.contains(&added.page_url);
            let finding = change(added, None, Some(added));
            if !seen_before {
                out.not_previously_checked.push(UnconfirmedView {
                    finding,
                    limit: CheckLimit::PageNotFullyObserved,
                });
            } else if could_not_have_found(added.dwarf_id) {
                out.not_previously_checked.push(UnconfirmedView {
                    finding,
                    limit: CheckLimit::ChecksUnavailable,
                });
            } else {
                out.new.push(finding);
            }
        }
    }

    order(&mut out.new);
    order(&mut out.persistent);
    order(&mut out.resolved);
    order_unconfirmed(&mut out.unverified);
    order_unconfirmed(&mut out.not_previously_checked);
    let pages_added = current
        .observed_pages
        .difference(&baseline.observed_pages)
        .count();
    let pages_missing_in_current = baseline
        .observed_pages
        .difference(&current.observed_pages)
        .count();
    out.coverage_delta = Some(nzw_contracts::workbench::CoverageDeltaView {
        baseline_observed_pages: baseline.observed_pages.len(),
        current_observed_pages: current.observed_pages.len(),
        pages_added,
        pages_missing_in_current,
        baseline_unavailable_checks: baseline.unavailable.values().sum(),
        current_unavailable_checks: current.unavailable.values().sum(),
        baseline_complete: baseline.run.complete,
        current_complete: current.run.complete,
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Confidence, Severity};
    use crate::evidence_store::StoredRun;

    fn run(id: &str, at: u64) -> StoredRun {
        StoredRun {
            run_id: id.to_owned(),
            application: "https://x.test".to_owned(),
            seed_url: "https://x.test/".to_owned(),
            recorded_at_unix_secs: at,
            complete: true,
            discovered_urls: 2,
        }
    }

    fn finding(rule: &str, page: &str, severity: Severity, dwarf: DwarfId) -> StoredFinding {
        StoredFinding {
            page_url: page.to_owned(),
            finding_index: 0,
            rule_id: rule.to_owned(),
            fingerprint: None,
            dwarf_id: dwarf,
            severity,
            confidence: Confidence::High,
            title: format!("{rule} on {page}"),
            summary: String::new(),
            remediation: None,
            evidence_refs: Vec::new(),
        }
    }

    fn basis(
        id: &str,
        at: u64,
        pages: &[&str],
        findings: Vec<StoredFinding>,
    ) -> StoredComparisonBasis {
        StoredComparisonBasis {
            run: run(id, at),
            max_pages: 50,
            max_depth: 2,
            observed_pages: pages.iter().map(|p| (*p).to_owned()).collect(),
            findings,
            unavailable: BTreeMap::new(),
            cut: false,
        }
    }

    const A: &str = "https://x.test/a";
    const B: &str = "https://x.test/b";

    fn compared(baseline: &StoredComparisonBasis, current: &StoredComparisonBasis) -> ComparedRuns {
        match compare(baseline, current) {
            RunComparisonView::Compared(out) => out,
            RunComparisonView::NotComparable { reasons } => panic!("not comparable: {reasons:?}"),
        }
    }

    #[test]
    fn a_finding_in_both_runs_persists_and_a_change_of_severity_shows() {
        let base = basis(
            "1",
            10,
            &[A],
            vec![finding("r", A, Severity::Medium, DwarfId::Netz)],
        );
        let now = basis(
            "2",
            20,
            &[A],
            vec![finding("r", A, Severity::High, DwarfId::Netz)],
        );
        let out = compared(&base, &now);
        assert_eq!(out.persistent.len(), 1);
        assert_eq!(
            (out.persistent[0].before, out.persistent[0].after),
            (Some(Severity::Medium), Some(Severity::High))
        );
        assert!(out.new.is_empty() && out.resolved.is_empty());
    }

    #[test]
    fn a_finding_gone_from_a_page_both_runs_observed_is_resolved_and_one_added_is_new() {
        let base = basis(
            "1",
            10,
            &[A, B],
            vec![finding("old", A, Severity::High, DwarfId::Netz)],
        );
        let now = basis(
            "2",
            20,
            &[A, B],
            vec![finding("fresh", B, Severity::Low, DwarfId::Netz)],
        );
        let out = compared(&base, &now);
        assert_eq!(out.resolved.len(), 1);
        assert_eq!(out.resolved[0].rule_id, "old");
        assert_eq!(out.new.len(), 1);
        assert_eq!(out.new[0].rule_id, "fresh");
        assert!(out.unverified.is_empty() && out.not_previously_checked.is_empty());
    }

    #[test]
    fn a_finding_on_a_page_the_current_run_did_not_fully_observe_is_unverified_not_resolved() {
        let base = basis(
            "1",
            10,
            &[A, B],
            vec![finding("r", B, Severity::High, DwarfId::Netz)],
        );
        let now = basis("2", 20, &[A], Vec::new());
        let out = compared(&base, &now);
        assert!(out.resolved.is_empty(), "it was never checked again");
        assert_eq!(out.unverified.len(), 1);
        assert_eq!(out.unverified[0].limit, CheckLimit::PageNotFullyObserved);
    }

    #[test]
    fn a_finding_on_a_page_the_baseline_did_not_observe_was_not_previously_checked() {
        let base = basis("1", 10, &[A], Vec::new());
        let now = basis(
            "2",
            20,
            &[A, B],
            vec![finding("r", B, Severity::High, DwarfId::Netz)],
        );
        let out = compared(&base, &now);
        assert!(out.new.is_empty(), "the baseline never looked at that page");
        assert_eq!(out.not_previously_checked.len(), 1);
        assert_eq!(
            out.not_previously_checked[0].limit,
            CheckLimit::PageNotFullyObserved
        );
    }

    #[test]
    fn a_specialist_that_lost_checks_cannot_confirm_a_resolution_and_one_that_gained_them_makes_findings_unseen_before()
     {
        let mut base = basis(
            "1",
            10,
            &[A],
            vec![finding("r", A, Severity::High, DwarfId::Zugaenglichkeits)],
        );
        let mut now = basis("2", 20, &[A], Vec::new());
        now.unavailable.insert(DwarfId::Zugaenglichkeits, 3);
        let out = compared(&base, &now);
        assert_eq!(out.resolved.len(), 0);
        assert_eq!(out.unverified[0].limit, CheckLimit::ChecksUnavailable);

        base.unavailable.insert(DwarfId::Zugaenglichkeits, 3);
        base.findings.clear();
        let mut gained = basis(
            "2",
            20,
            &[A],
            vec![finding("r", A, Severity::High, DwarfId::Zugaenglichkeits)],
        );
        gained.unavailable.insert(DwarfId::Zugaenglichkeits, 0);
        let out = compared(&base, &gained);
        assert!(out.new.is_empty(), "the baseline could not have found it");
        assert_eq!(
            out.not_previously_checked[0].limit,
            CheckLimit::ChecksUnavailable
        );
    }

    #[test]
    fn several_findings_of_one_rule_on_a_page_pair_up_and_the_surplus_is_new_or_gone() {
        let base = basis(
            "1",
            10,
            &[A],
            vec![finding("r", A, Severity::High, DwarfId::Netz)],
        );
        let now = basis(
            "2",
            20,
            &[A],
            vec![
                finding("r", A, Severity::High, DwarfId::Netz),
                finding("r", A, Severity::Low, DwarfId::Netz),
            ],
        );
        let out = compared(&base, &now);
        assert_eq!((out.persistent.len(), out.new.len()), (1, 1));
        let fewer_now = basis(
            "4",
            40,
            &[A],
            vec![finding("r", A, Severity::High, DwarfId::Netz)],
        );
        let reverse = compared(&now, &fewer_now);
        assert_eq!((reverse.persistent.len(), reverse.resolved.len()), (1, 1));
    }

    #[test]
    fn lists_put_the_most_severe_first() {
        let base = basis("1", 10, &[A], Vec::new());
        let now = basis(
            "2",
            20,
            &[A],
            vec![
                finding("low", A, Severity::Low, DwarfId::Netz),
                finding("crit", A, Severity::Critical, DwarfId::Netz),
            ],
        );
        let rules: Vec<_> = compared(&base, &now)
            .new
            .into_iter()
            .map(|c| c.rule_id)
            .collect();
        assert_eq!(rules, ["crit", "low"]);
    }

    #[test]
    fn runs_that_differ_in_what_was_audited_are_not_compared_and_every_reason_is_given() {
        let base = basis("1", 10, &[A], Vec::new());
        let mut now = basis("2", 20, &[A], Vec::new());
        now.run.application = "https://other.test".to_owned();
        now.run.seed_url = "https://other.test/".to_owned();
        now.max_pages = 100;
        now.cut = true;
        let RunComparisonView::NotComparable { reasons } = compare(&base, &now) else {
            panic!("these runs must not be compared");
        };
        assert_eq!(reasons.len(), 4, "{reasons:?}");
        assert!(
            reasons
                .iter()
                .any(|r| matches!(r, NotComparable::DifferentApplication { .. }))
        );
        assert!(
            reasons
                .iter()
                .any(|r| matches!(r, NotComparable::DifferentSeed { .. }))
        );
        assert!(reasons.iter().any(|r| matches!(
            r,
            NotComparable::DifferentBounds { baseline, current }
                if baseline.max_pages == 50 && current.max_pages == 100
        )));
        assert!(reasons.contains(&NotComparable::TooLarge));
    }

    #[test]
    fn a_run_is_not_compared_with_itself_or_with_a_newer_baseline() {
        let one = basis("1", 10, &[A], Vec::new());
        assert_eq!(
            compare(&one, &one),
            RunComparisonView::NotComparable {
                reasons: vec![NotComparable::SameRun]
            }
        );
        let newer = basis("2", 20, &[A], Vec::new());
        assert_eq!(
            compare(&newer, &one),
            RunComparisonView::NotComparable {
                reasons: vec![NotComparable::BaselineNotOlder]
            }
        );
    }

    fn only(pages: &[&str]) -> BTreeSet<String> {
        pages.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn a_page_check_is_compared_with_a_crawl_of_other_bounds_and_only_on_the_pages_it_names() {
        // The crawl found a problem on both pages and the check looked at one of them.
        let mut crawl = basis(
            "crawl",
            10,
            &[A, B],
            vec![
                finding("gone", A, Severity::High, DwarfId::Netz),
                finding("kept", A, Severity::Low, DwarfId::Netz),
                finding("elsewhere", B, Severity::High, DwarfId::Netz),
            ],
        );
        crawl.max_pages = 50;
        let mut check = basis(
            "check",
            20,
            &[A],
            vec![
                finding("kept", A, Severity::Low, DwarfId::Netz),
                finding("fresh", A, Severity::Medium, DwarfId::Netz),
            ],
        );
        check.max_pages = 1;
        check.max_depth = 0;
        let out = compare_pages(&crawl, &check, &only(&[A]));
        let rules =
            |list: &[FindingChangeView]| list.iter().map(|c| c.rule_id.clone()).collect::<Vec<_>>();
        assert_eq!(rules(&out.resolved), ["gone"]);
        assert_eq!(rules(&out.persistent), ["kept"]);
        assert_eq!(rules(&out.new), ["fresh"]);
        assert!(
            out.unverified.is_empty(),
            "a problem on a page the check did not name is not called gone: {out:?}"
        );
        // The same two runs are refused by the whole-run comparison, because their bounds differ.
        assert!(matches!(
            compare(&crawl, &check),
            RunComparisonView::NotComparable { .. }
        ));
    }

    #[test]
    fn a_problem_is_gone_only_when_its_specialist_had_every_check_it_needed() {
        let crawl = basis(
            "crawl",
            10,
            &[A],
            vec![finding("old", A, Severity::High, DwarfId::Leistungs)],
        );
        let mut check = basis("check", 20, &[A], Vec::new());
        // A crawl that lacked checks all over does not make a clean page unconfirmed...
        let mut lacking_crawl = crawl.clone();
        lacking_crawl.unavailable.insert(DwarfId::Leistungs, 9);
        let out = compare_pages(&lacking_crawl, &check, &only(&[A]));
        assert_eq!(out.resolved.len(), 1, "{out:?}");
        // ...but a check that lacked even one for that specialist cannot say the problem is gone.
        check.unavailable.insert(DwarfId::Leistungs, 1);
        let out = compare_pages(&crawl, &check, &only(&[A]));
        assert_eq!(out.resolved.len(), 0);
        assert_eq!(out.unverified.len(), 1);
        assert_eq!(out.unverified[0].limit, CheckLimit::ChecksUnavailable);
    }

    #[test]
    fn a_page_the_check_did_not_fully_observe_is_never_called_clean() {
        let crawl = basis(
            "crawl",
            10,
            &[A],
            vec![finding("old", A, Severity::High, DwarfId::Netz)],
        );
        let check = basis("check", 20, &[], Vec::new());
        let out = compare_pages(&crawl, &check, &only(&[A]));
        assert_eq!(out.resolved.len(), 0);
        assert_eq!(out.unverified[0].limit, CheckLimit::PageNotFullyObserved);
    }

    #[test]
    fn a_new_problem_is_unconfirmed_when_the_crawl_lacked_checks_for_its_specialist() {
        let mut crawl = basis("crawl", 10, &[A], Vec::new());
        crawl.unavailable.insert(DwarfId::Leistungs, 3);
        let check = basis(
            "check",
            20,
            &[A],
            vec![finding("fresh", A, Severity::Low, DwarfId::Leistungs)],
        );
        let out = compare_pages(&crawl, &check, &only(&[A]));
        assert_eq!(out.new.len(), 0);
        assert_eq!(out.not_previously_checked.len(), 1);
    }

    #[test]
    fn equal_nonzero_unavailable_counts_still_prevent_false_resolved_and_new() {
        let mut base = basis(
            "1",
            10,
            &[A],
            vec![finding("old", A, Severity::High, DwarfId::Zugaenglichkeits)],
        );
        base.unavailable.insert(DwarfId::Zugaenglichkeits, 2);
        let mut now = basis(
            "2",
            20,
            &[A],
            vec![finding(
                "added",
                A,
                Severity::High,
                DwarfId::Zugaenglichkeits,
            )],
        );
        now.unavailable.insert(DwarfId::Zugaenglichkeits, 2);

        let out = compared(&base, &now);
        assert!(out.resolved.is_empty(), "must not mark gone as resolved");
        assert!(out.new.is_empty(), "must not mark added as new");
        assert_eq!(out.unverified.len(), 1);
        assert_eq!(out.not_previously_checked.len(), 1);
    }
}
