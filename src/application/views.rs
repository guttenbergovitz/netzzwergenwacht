//! Views of what the evidence store holds, in the types an interface can use without the engine.
//!
//! Each function copies facts; none of them computes a verdict. A value the store does not hold
//! stays absent.

use nzw_contracts::workbench::{
    AcceptanceView, CoverageView, DomainView, EvidenceView, FindingView, RunRef, RunSummaryView,
    ToolStatus, ToolView, VerdictsView,
};

use crate::analysis::assessment::domain_for_rule;
use crate::doctor::{DoctorCheck, DoctorStatus};
use crate::evidence_store::{StoredCoverage, StoredFinding, StoredRun, StoredVerdicts};

/// A summary of a stored run, with the verdicts it was recorded with when it has any.
pub(super) fn summary(run: &StoredRun, verdicts: Option<&StoredVerdicts>) -> RunSummaryView {
    RunSummaryView {
        run: RunRef(run.run_id.clone()),
        application: run.application.clone(),
        seed_url: run.seed_url.clone(),
        recorded_at_unix_secs: run.recorded_at_unix_secs,
        complete: run.complete,
        discovered_urls: run.discovered_urls,
        overall: verdicts.map(|v| v.assessment.overall_verdict),
        acceptance: verdicts
            .and_then(|v| v.acceptance.as_ref())
            .map(|acceptance| acceptance.outcome),
    }
}

/// The page counts of a stored run.
pub(super) const fn coverage(stored: &StoredCoverage) -> CoverageView {
    CoverageView {
        discovered: stored.discovered_urls,
        fetched: stored.fetched_urls,
        analysed: stored.analysed_urls,
        failed: stored.failed_urls,
        skipped_budget: stored.skipped_budget_urls,
        cancelled: stored.cancelled_urls,
        robots_blocked: stored.robots_blocked_urls,
        complete: stored.complete,
        budget_exhausted: stored.budget_exhausted,
        deadline_reached: stored.deadline_reached,
        cancelled_by_request: stored.cancelled_by_request,
    }
}

/// The verdicts a run was recorded with.
pub(super) fn verdicts(stored: &StoredVerdicts) -> VerdictsView {
    VerdictsView {
        overall: stored.assessment.overall_verdict,
        domains: stored
            .assessment
            .domains
            .iter()
            .map(|d| DomainView {
                domain: d.domain,
                verdict: d.verdict,
                critical_high: d.critical_high_count,
                medium: d.medium_count,
                low_info: d.low_info_count,
                checks_unavailable: d.checks_unavailable,
                rationale: d.rationale.clone(),
            })
            .collect(),
        blockers: stored.assessment.blockers.clone(),
        limitations: stored.assessment.limitations.clone(),
        acceptance: stored.acceptance.as_ref().map(|a| AcceptanceView {
            outcome: a.outcome,
            violations: a.violations.clone(),
            waived_findings: a.waived_findings,
        }),
    }
}

/// A stored finding with the evidence references recorded with it.
pub(super) fn finding(stored: StoredFinding) -> FindingView {
    FindingView {
        domain: domain_for_rule(stored.dwarf_id, &stored.rule_id),
        finding_index: stored.finding_index,
        page_url: stored.page_url,
        rule_id: stored.rule_id,
        dwarf: stored.dwarf_id.display_name().to_owned(),
        severity: stored.severity,
        confidence: stored.confidence,
        title: stored.title,
        summary: stored.summary,
        remediation: stored.remediation,
        evidence: stored
            .evidence_refs
            .into_iter()
            .map(|reference| EvidenceView {
                source: match serde_json::to_value(reference.source) {
                    Ok(serde_json::Value::String(name)) => name,
                    _ => String::from("unknown"),
                },
                detail: reference.detail,
            })
            .collect(),
    }
}

/// What an instrument makes possible. A missing one lowers coverage; it never counts as a pass.
fn enables(id: &str) -> &'static str {
    match id {
        "chromium" => {
            "Browser-backed collection: rendered DOM, layout, interaction and runtime errors."
        }
        "node" => "The browser harness that drives Chromium.",
        "axe" => "Rendered accessibility checks with axe-core.",
        "lighthouse" => "Lighthouse performance and best-practice audits.",
        "vnu" => "HTML conformance validation with the Nu HTML Checker.",
        "testssl" => "TLS protocol and cipher enumeration with testssl.sh.",
        _ => "",
    }
}

/// An instrument check, as an interface shows it.
pub(super) fn tool(check: &DoctorCheck) -> ToolView {
    ToolView {
        id: check.id.to_owned(),
        name: check.name.to_owned(),
        status: match check.status {
            DoctorStatus::Ready => ToolStatus::Ready,
            DoctorStatus::Optional => ToolStatus::Optional,
            DoctorStatus::Missing => ToolStatus::Missing,
            DoctorStatus::Unsupported => ToolStatus::Unsupported,
        },
        detail: check.detail.clone(),
        hint: check.hint.clone(),
        enables: enables(check.id).to_owned(),
    }
}
