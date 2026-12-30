use super::*;
use crate::discovery::{
    CrawlCoverage, CrawlSummary, DiscoveredPage, DwarfAnalysisTotal, PageCrawlStatus,
    PageDiagnostics, PageFinding, PageType, SystemicClassification, SystemicIssue,
};
use crate::domain::TargetPolicy;
use crate::domain::{AuditTarget, Confidence, EvidenceRef, EvidenceSource, RuleId, Severity};

fn issue(severity: Severity, dwarf_id: DwarfId) -> SystemicIssue {
    SystemicIssue {
        id: String::from("systemic.sec.hsts"),
        rule_id: crate::domain::RuleId::new("sec.header.hsts_missing"),
        affected_urls: vec![
            String::from("https://example.org/"),
            String::from("https://example.org/a"),
        ],
        affected_page_types: vec![],
        classification: SystemicClassification::SuspectedCommonConfiguration,
        summary: String::from("HSTS is absent on two observed pages."),
        recurrence_confidence: Confidence::High,
        shared_cause_confidence: Confidence::Medium,
        severity,
        dwarf_id,
    }
}

#[test]
fn a_crawl_exposes_per_page_findings_and_target_observations() {
    let target =
        AuditTarget::parse("https://example.org/a", TargetPolicy::PublicOnly).expect("target");
    let mut state = AppState::default();
    let artefacts = DiagnosticArtefacts {
        target: String::from("https://example.org/"),
        mode: crate::events::DiagnosticRunMode::ReconnaissanceCrawl,
        snapshot: None,
        audit_report: None,
        investigation_report: None,
        patrol_report: None,
        crawl_summary: Some(CrawlSummary {
            seed: target.clone(),
            pages: vec![DiscoveredPage {
                url: target,
                page_type: PageType::Article,
                depth: 0,
                status: PageCrawlStatus::Investigated,
            }],
            systemic_issues: Vec::new(),
            budget_exhausted: false,
            graph_results: Vec::new(),
            coverage: CrawlCoverage::default(),
            resources: Vec::new(),
            page_resources: Vec::new(),
            analysis_totals: vec![DwarfAnalysisTotal {
                dwarf_id: DwarfId::Netz,
                checks_evaluated: 10,
                checks_passed: 7,
                checks_failed: 1,
                checks_skipped: 2,
                checks_unavailable: 0,
                findings_count: 1,
            }],
            page_diagnostics: vec![PageDiagnostics {
                url: String::from("https://example.org/a"),
                http_status: Some(404),
                page_type: PageType::Article,
                status: PageCrawlStatus::Investigated,
                checks_passed: 7,
                checks_failed: 1,
                checks_skipped: 2,
                checks_unavailable: 0,
                findings: vec![PageFinding {
                    rule_id: RuleId::new("netz.http.status_error"),
                    dwarf_id: DwarfId::Netz,
                    severity: Severity::High,
                    confidence: Confidence::High,
                    title: String::from("HTTP 404"),
                    summary: String::from("The page returned 404 Not Found."),
                    remediation: Some(String::from("Publish the page or remove the link.")),
                    evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpStatus, "status=404")],
                    fingerprint: crate::domain::FindingFingerprint::default(),
                }],
                external_links: Vec::new(),
            }],
            page_validators: Vec::new(),
            recovery_errors: Vec::new(),
            browser_sampling: None,
        }),
        history_reports: Vec::new(),
        regression_report: None,
        elapsed_ms: 500,
    };

    state.ingest_artefacts(artefacts);

    assert_eq!(state.findings.len(), 1, "one page finding becomes one row");
    let finding = &state.findings[0];
    assert_eq!(finding.rule_id, "netz.http.status_error");
    assert_eq!(
        finding.evidence_refs.len(),
        1,
        "the finding keeps the evidence it was raised from"
    );
    assert_eq!(finding.evidence_refs[0].detail, "status=404");

    let row = state.target_rows.first().expect("target row");
    assert_eq!(row.http_status, Some(404), "the observed status is shown");
    assert_eq!(row.findings_count, Some(1), "the page finding is counted");

    let brigade = state
        .brigade_rows
        .iter()
        .find(|row| row.dwarf_id == DwarfId::Netz)
        .expect("network row");
    assert_eq!(brigade.checks_total, 10);
    assert_eq!(brigade.checks_passed, 7);
    assert_eq!(brigade.checks_failed, 1);
    assert_eq!(brigade.checks_skipped, 2);
    assert_eq!(brigade.checks_inconclusive, 0);
}

#[test]
fn a_crawl_credits_the_brigade_and_lists_systemic_clusters_as_findings() {
    let target =
        AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).expect("target");
    let mut state = AppState::default();
    let artefacts = DiagnosticArtefacts {
        target: String::from("https://example.org/"),
        mode: crate::events::DiagnosticRunMode::ReconnaissanceCrawl,
        snapshot: None,
        audit_report: None,
        investigation_report: None,
        patrol_report: None,
        crawl_summary: Some(CrawlSummary {
            seed: target,
            pages: Vec::new(),
            systemic_issues: vec![issue(Severity::High, DwarfId::Sicherheits)],
            budget_exhausted: false,
            graph_results: Vec::new(),
            coverage: CrawlCoverage::default(),
            resources: Vec::new(),
            page_resources: Vec::new(),
            analysis_totals: vec![DwarfAnalysisTotal {
                dwarf_id: DwarfId::Sicherheits,
                checks_evaluated: 12,
                checks_passed: 9,
                checks_failed: 2,
                checks_skipped: 1,
                checks_unavailable: 0,
                findings_count: 1,
            }],
            page_diagnostics: Vec::new(),
            page_validators: Vec::new(),
            recovery_errors: Vec::new(),
            browser_sampling: None,
        }),
        history_reports: Vec::new(),
        regression_report: None,
        elapsed_ms: 1_000,
    };

    state.ingest_artefacts(artefacts);

    assert_eq!(
        state.findings.len(),
        1,
        "one systemic cluster becomes one finding"
    );
    let finding = &state.findings[0];
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.dwarf_id, DwarfId::Sicherheits);
    assert_eq!(finding.rule_id, "sec.header.hsts_missing");

    let row = state
        .brigade_rows
        .iter()
        .find(|row| row.dwarf_id == DwarfId::Sicherheits)
        .expect("security row");
    assert_eq!(row.checks_total, 12);
    assert_eq!(row.findings_count, 1);
    assert_eq!(row.status, OperationalStatus::Done);

    let untouched = state
        .brigade_rows
        .iter()
        .find(|row| row.dwarf_id == DwarfId::Leistungs)
        .expect("performance row");
    assert_eq!(untouched.checks_total, 0);
    assert_eq!(untouched.status, OperationalStatus::Waiting);
    assert!(
        !state.topology_rows.is_empty(),
        "crawl should populate Topology rows"
    );
}

#[test]
fn findings_sort_orders_severity_and_confidence_descending() {
    let make_row = |index: usize, severity: Severity, confidence: Confidence| FindingRow {
        index,
        dwarf_id: DwarfId::Sicherheits,
        rule_id: format!("rule.{index}"),
        severity,
        confidence,
        evidence_level: EvidenceLevel::Source,
        target_url: String::from("https://example.org/"),
        title: String::from("title"),
        description: String::from("desc"),
        recommendation: String::from("rec"),
        evidence_refs: Vec::new(),
        primary_evidence_category: EvidenceCategory::Http,
    };

    let mut state = AppState {
        findings: vec![
            make_row(0, Severity::Info, Confidence::Low),
            make_row(1, Severity::Critical, Confidence::Medium),
            make_row(2, Severity::High, Confidence::High),
        ],
        ..AppState::default()
    };

    state.finding_sort = FindingSortOrder::SeverityDesc;
    state.refresh_visible_findings();
    assert_eq!(state.visible_finding_indices, vec![1, 2, 0]);

    state.finding_sort = FindingSortOrder::ConfidenceDesc;
    state.refresh_visible_findings();
    assert_eq!(state.visible_finding_indices, vec![2, 1, 0]);
}

#[test]
fn quality_verdict_never_falls_back_to_pass_and_brigade_avoids_false_done() {
    let mut state = AppState::default();
    state.target_rows.push(TargetSurfaceRow {
        display_url: String::from("https://example.org/"),
        discovery_source: String::from("seed"),
        depth: 0,
        page_type: String::from("html"),
        state: TargetInspectionState::Failed,
        http_status: None,
        evidence_summary: String::from("none"),
        findings_count: Some(0),
    });
    assert_eq!(state.quality_verdict_summary().0, "ERROR");

    state.target_rows[0].state = TargetInspectionState::Completed;
    assert_eq!(state.quality_verdict_summary().0, "INSUFF");

    assert_eq!(
        super::brigade_status_for_counts(0, 0, 0, 0, 0),
        OperationalStatus::Unavailable
    );
    assert_eq!(
        super::brigade_status_for_counts(4, 0, 0, 2, 2),
        OperationalStatus::Unavailable
    );
    assert_eq!(
        super::brigade_status_for_counts(4, 2, 0, 0, 2),
        OperationalStatus::Partial
    );
}
