//! Recorded runs for tests, built by hand so each test states what it depends on.

use nzw_contracts::finding::{Confidence, Severity};
use nzw_contracts::verdict::{AcceptanceOutcome, DomainVerdict, QualityDomain};
use nzw_contracts::workbench::{
    AcceptanceView, CoverageView, DomainView, FindingView, OverviewView, RunDetailView, RunRef,
    RunSummaryView, VerdictsView,
};

/// Page counts of a run with five URLs discovered and four analysed.
pub(crate) fn coverage(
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

fn domain(
    quality: QualityDomain,
    verdict: DomainVerdict,
    critical_high: usize,
    rationale: &str,
) -> DomainView {
    DomainView {
        domain: quality,
        verdict,
        critical_high,
        medium: usize::from(critical_high > 0),
        low_info: 0,
        checks_unavailable: usize::from(matches!(
            verdict,
            DomainVerdict::NotEvaluated | DomainVerdict::InsufficientEvidence
        )),
        rationale: rationale.to_owned(),
    }
}

/// A recorded scan whose domains show every verdict an audit can give.
pub(crate) fn fixture(acceptance: Option<AcceptanceOutcome>, with_verdicts: bool) -> OverviewView {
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
        domains: vec![
            domain(
                QualityDomain::Accessibility,
                DomainVerdict::NotEvaluated,
                0,
                "None of this domain's checks was evaluated (3 skipped or unavailable).",
            ),
            domain(
                QualityDomain::Performance,
                DomainVerdict::ExecutionError,
                0,
                "Evidence acquisition failed (http); nothing was established about this domain.",
            ),
            domain(
                QualityDomain::Privacy,
                DomainVerdict::InsufficientEvidence,
                0,
                "2 check(s) skipped or unavailable; cannot assert pass.",
            ),
            domain(
                QualityDomain::Reliability,
                DomainVerdict::Pass,
                0,
                "4 check(s) passed with no blocking findings.",
            ),
            domain(
                QualityDomain::SurfaceSecurity,
                DomainVerdict::Fail,
                2,
                "2 critical/high and 1 medium finding(s) observed.",
            ),
            domain(
                QualityDomain::VisualQuality,
                DomainVerdict::NotApplicable,
                0,
                "No rules applicable in this run.",
            ),
        ],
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
            theme: nzw_contracts::theme::Theme::Other,
            finding_index: 0,
            domain: QualityDomain::SurfaceSecurity,
            page_url: "http://example.test/".to_owned(),
            rule_id: "sec.headers.csp".to_owned(),
            dwarf: "SicherheitsZwerg".to_owned(),
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Content-Security-Policy is missing".to_owned(),
            summary: String::new(),
            remediation: None,
            evidence: Vec::new(),
            waiver: None,
            lifecycle_state: None,
        }],
        serious_findings_truncated: false,
    }
}
