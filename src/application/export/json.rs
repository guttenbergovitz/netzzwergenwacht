//! The run as JSON, for a tool.
//!
//! The document is serialised from the contract types, so a field added to a view is exported
//! without a second edit and the two cannot drift.

use nzw_contracts::workbench::{
    CoverageView, FindingView, RunDetailView, RunSummaryView, VerdictsView,
};
use serde::Serialize;

use super::header::ExportFacts;

/// Identifies the document, so a tool can refuse one it does not know.
const KIND: &str = "nzw.workbench.export";

/// Bumped when a field of the document changes meaning or goes away.
const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
struct Document<'a> {
    schema_version: u32,
    kind: &'static str,
    run: &'a RunSummaryView,
    scope: String,
    truncated: bool,
    waivers_recorded: bool,
    notices: Vec<&'static str>,
    coverage: &'a CoverageView,
    /// Absent when the run was recorded without verdicts. They are never computed afterwards.
    verdicts: Option<&'a VerdictsView>,
    findings: &'a [&'a FindingView],
}

/// The JSON text for these findings.
pub(super) fn render(
    facts: &ExportFacts,
    detail: &RunDetailView,
    findings: &[&FindingView],
) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec_pretty(&Document {
        schema_version: SCHEMA_VERSION,
        kind: KIND,
        run: &detail.summary,
        scope: facts.scope_sentence(),
        truncated: facts.truncated,
        waivers_recorded: facts.waivers_recorded,
        notices: facts.notices(),
        coverage: &detail.coverage,
        verdicts: detail.verdicts.as_ref(),
        findings,
    })
}

#[cfg(test)]
pub(super) mod fixtures {
    use nzw_contracts::finding::{Confidence, Severity};
    use nzw_contracts::verdict::QualityDomain;
    use nzw_contracts::workbench::{
        CoverageView, FindingView, RunDetailView, RunRef, RunSummaryView,
    };

    pub(in crate::application::export) fn detail() -> RunDetailView {
        RunDetailView {
            summary: RunSummaryView {
                run: RunRef("run-1".to_owned()),
                application: "https://x.test".to_owned(),
                seed_url: "https://x.test/".to_owned(),
                recorded_at_unix_secs: 1_700_000_000,
                complete: true,
                discovered_urls: 3,
                overall: None,
                acceptance: None,
            },
            coverage: CoverageView {
                discovered: 3,
                fetched: 3,
                analysed: 3,
                failed: 0,
                skipped_budget: 0,
                cancelled: 0,
                robots_blocked: 0,
                complete: true,
                budget_exhausted: false,
                deadline_reached: Some(false),
                cancelled_by_request: Some(false),
            },
            verdicts: None,
        }
    }

    pub(in crate::application::export) fn finding(rule: &str, severity: Severity) -> FindingView {
        FindingView {
            theme: nzw_contracts::theme::Theme::Other,
            page_url: "https://x.test/a".to_owned(),
            finding_index: 0,
            domain: QualityDomain::SurfaceSecurity,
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
}

#[cfg(test)]
mod tests {
    use super::fixtures::{detail, finding};
    use super::*;
    use nzw_contracts::finding::Severity;

    #[test]
    fn the_json_export_reads_back_into_the_contract_types() {
        let one = finding("sec.csp", Severity::High);
        let out = render(&ExportFacts::for_tests(1, 1, ""), &detail(), &[&one]).expect("encode");
        let value: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["kind"], "nzw.workbench.export");
        assert_eq!(value["truncated"], false);
        assert_eq!(value["scope"], "All 1 finding");
        let back: Vec<FindingView> =
            serde_json::from_value(value["findings"].clone()).expect("findings");
        assert_eq!(back, vec![one]);
        let run: RunSummaryView = serde_json::from_value(value["run"].clone()).expect("run");
        assert_eq!(run, detail().summary);
    }

    #[test]
    fn a_run_without_verdicts_says_none_and_a_cut_run_says_so() {
        let mut facts = ExportFacts::for_tests(5, 2, "severity High");
        facts.truncated = true;
        facts.waivers_recorded = false;
        let out = render(&facts, &detail(), &[]).expect("encode");
        let value: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
        assert!(value["verdicts"].is_null(), "no verdict is invented");
        assert_eq!(value["truncated"], true);
        assert_eq!(value["waivers_recorded"], false);
        assert_eq!(value["scope"], "2 of 5 findings. Filters: severity High");
        assert_eq!(value["notices"].as_array().map(Vec::len), Some(2));
    }
}
