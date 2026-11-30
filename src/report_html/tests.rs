use super::*;
use crate::analysis;
use crate::analysis::assessment::{DomainAssessment, QualityDomain, assess_audit_report};
use crate::brigade::DwarfId;
use crate::discovery::{
    CrawlCoverage, ResourceCoverage, ResourceKind, ResourceObservation, ResourceStatus,
    SystemicClassification, SystemicIssue,
};
use crate::domain::{
    AuditTarget, CollectorOutcome, Confidence, EvidenceLevel, EvidenceRef, EvidenceSnapshot,
    EvidenceSource, Finding, FindingCategory, FindingFingerprint, FindingKind, HttpEvidence,
    Measurement, MeasurementUnit, RuleId, TargetPolicy,
};

#[test]
fn audit_html_escapes_hostile_strings_and_includes_verdict_and_findings() {
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let body_html =
        "<html><head><title><script>alert(1)</script></title></head><body>Hi</body></html>";
    let snapshot = EvidenceSnapshot {
        target: target.clone(),
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: vec![],
                headers: vec![],
                body_bytes: body_html.len(),
                body_text: body_html.to_owned(),
                body_truncated: false,
                elapsed_ms: Measurement::Measured {
                    value: 42,
                    unit: MeasurementUnit::Milliseconds,
                },
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "not requested".to_owned(),
        },
        browser: CollectorOutcome::Skipped {
            reason: "not requested".to_owned(),
        },
        lighthouse: CollectorOutcome::Skipped {
            reason: "not requested".to_owned(),
        },
        axe: CollectorOutcome::Skipped {
            reason: "not requested".to_owned(),
        },
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let mut report = analysis::run_all(&snapshot);
    report.analysers[0].findings.push(Finding {
        rule_id: RuleId::new("sec.test.xss"),
        category: FindingCategory::Security,
        kind: FindingKind::Deterministic,
        severity: Severity::Critical,
        confidence: Confidence::High,
        evidence_level: EvidenceLevel::Source,
        title: "Hostile <script>alert(1)</script> title".to_owned(),
        summary: "Observed unescaped <img onerror=alert(1)>".to_owned(),
        remediation: Some("Escape HTML before rendering.".to_owned()),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            "<script>alert(1)</script>",
        )],
        fingerprint: FindingFingerprint("fp-1".to_owned()),
    });
    report.summary.critical_findings += 1;
    let assessment = assess_audit_report(&report);

    let html = render_audit_html(&report, &assessment);
    assert!(html.contains("<!doctype html>"));
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("Top Blockers"));
    assert!(html.contains("Escape HTML before rendering."));
    assert!(html.contains("sec.test.xss"));
}

#[test]
fn scan_html_renders_systemic_clusters_and_coverage() {
    let coverage = CrawlCoverage {
        discovered_urls: 12,
        fetched_urls: 10,
        analysed_urls: 10,
        failed_urls: 1,
        skipped_budget_urls: 1,
        max_pages: 50,
        max_depth: 3,
        complete: true,
        deadline_reached: false,
        resources: ResourceCoverage {
            discovered_resources: 5,
            fetched_resources: 4,
            failed_resources: 1,
            ..ResourceCoverage::default()
        },
        ..CrawlCoverage::default()
    };
    let issues = vec![SystemicIssue {
        id: "cluster-1".to_owned(),
        rule_id: RuleId::new("browser.runtime.console_error"),
        affected_urls: vec![
            "https://example.com/".to_owned(),
            "https://example.com/pricing".to_owned(),
        ],
        affected_page_types: vec![],
        classification: SystemicClassification::VerifiedCommonCause,
        summary: "Shared <script> analytics bundle failed on 2 pages".to_owned(),
        recurrence_confidence: Confidence::High,
        shared_cause_confidence: Confidence::High,
        severity: Severity::High,
        dwarf_id: DwarfId::Browser,
    }];
    let resources = vec![ResourceObservation {
        url: "https://cdn.example.com/app.js".to_owned(),
        kind: ResourceKind::Script,
        status: ResourceStatus::Failed,
        http_status: Some(500),
        error: Some("HTTP 500".to_owned()),
        ..ResourceObservation::default()
    }];
    let assessment = QualityAssessment {
        domains: vec![DomainAssessment {
            domain: QualityDomain::RuntimeStability,
            verdict: DomainVerdict::Fail,
            critical_high_count: 1,
            medium_count: 0,
            low_info_count: 0,
            checks_unavailable: 0,
            rationale: "1 systemic runtime error".to_owned(),
        }],
        overall_verdict: DomainVerdict::Fail,
        blockers: vec!["browser.runtime.console_error on 2 pages".to_owned()],
        limitations: vec![],
        fix_first: vec![],
    };

    let html = render_scan_html(&ScanHtmlInput {
        run_id: "run-123",
        application: "https://example.com/",
        seed_url: "https://example.com/",
        coverage: &coverage,
        resources: &resources,
        systemic_issues: &issues,
        graph_results: &[],
        quality_assessment: &assessment,
        stored_at: Some("/tmp/evidence.db"),
    });

    assert!(html.contains("Systemic Issues (Clustered Across Pages)"));
    assert!(html.contains("browser.runtime.console_error"));
    assert!(html.contains("https://cdn.example.com/app.js"));
    assert!(!html.contains("<script> analytics"));
    assert!(html.contains("&lt;script&gt; analytics"));
}

#[test]
fn scan_html_prioritises_failed_and_heaviest_resources_and_summarises_payload() {
    let coverage = CrawlCoverage {
        discovered_urls: 2,
        fetched_urls: 2,
        analysed_urls: 2,
        resources: ResourceCoverage {
            discovered_resources: 3,
            fetched_resources: 2,
            failed_resources: 1,
            ..ResourceCoverage::default()
        },
        ..CrawlCoverage::default()
    };
    let resources = vec![
        ResourceObservation {
            url: "https://example.com/small.css".to_owned(),
            kind: ResourceKind::Stylesheet,
            status: ResourceStatus::Fetched,
            http_status: Some(200),
            byte_len: Some(2_048),
            content_encoding: Some("gzip".to_owned()),
            ..ResourceObservation::default()
        },
        ResourceObservation {
            url: "https://example.com/heavy.js".to_owned(),
            kind: ResourceKind::Script,
            status: ResourceStatus::Fetched,
            http_status: Some(200),
            byte_len: Some(150_000),
            content_encoding: None,
            ..ResourceObservation::default()
        },
        ResourceObservation {
            url: "https://example.com/broken.js".to_owned(),
            kind: ResourceKind::Script,
            status: ResourceStatus::Failed,
            http_status: Some(503),
            error: Some("HTTP 503".to_owned()),
            ..ResourceObservation::default()
        },
    ];
    let assessment = QualityAssessment {
        domains: vec![],
        overall_verdict: DomainVerdict::Fail,
        blockers: vec![],
        limitations: vec![],
        fix_first: vec![],
    };

    let html = render_scan_html(&ScanHtmlInput {
        run_id: "run-prio",
        application: "https://example.com/",
        seed_url: "https://example.com/",
        coverage: &coverage,
        resources: &resources,
        systemic_issues: &[],
        graph_results: &[],
        quality_assessment: &assessment,
        stored_at: None,
    });

    let broken_pos = html.find("https://example.com/broken.js").unwrap();
    let heavy_pos = html.find("https://example.com/heavy.js").unwrap();
    let small_pos = html.find("https://example.com/small.css").unwrap();
    assert!(broken_pos < heavy_pos);
    assert!(heavy_pos < small_pos);
    assert!(html.contains("uncompressed"));
    assert!(html.contains("Measured payload"));
}

#[test]
fn diff_html_renders_regressions_and_escapes_hostile_strings() {
    let mut diff = crate::persistence::RegressionReport {
        baseline_target: "https://example.com/".to_owned(),
        current_target: "https://example.com/".to_owned(),
        baseline_captured_at_unix_secs: 100,
        current_captured_at_unix_secs: 200,
        not_comparable_reason: None,
        new_findings: vec![Finding {
            fingerprint: FindingFingerprint("fp-new".to_owned()),
            rule_id: RuleId::new("sec.test.new"),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "New <script>alert(1)</script> regression".to_owned(),
            summary: "Regression details".to_owned(),
            evidence_refs: vec![],
            remediation: Some("Fix it".to_owned()),
        }],
        persisting_findings: vec![],
        resolved_findings: vec![],
        unverified_findings: vec![],
        changed_findings: vec![],
        worsened_findings: vec![],
        improved_findings: vec![],
        reintroduced_findings: vec![],
        summary: crate::persistence::RegressionSummary {
            new_count: 1,
            ..Default::default()
        },
        rendered_text: None,
    };
    diff.summary.resolved_count = 2;

    let html = render_diff_html(&diff);
    assert!(html.contains("REGRESSIONS"));
    assert!(html.contains("New Findings (1)"));
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[test]
fn batch_html_renders_portfolio_table_and_escapes_errors() {
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snapshot = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        tls: CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        browser: CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        lighthouse: CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        axe: CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let report = analysis::run_all(&snapshot);
    let html = render_batch_html(
        2,
        1,
        1,
        &[BatchHtmlError {
            raw_target: "http://<bad>",
            error: "invalid host",
        }],
        &[BatchHtmlItem {
            report: &report,
            passed: false,
        }],
    );
    assert!(html.contains("Batch Portfolio Audit"));
    assert!(html.contains("https://example.com/"));
    assert!(!html.contains("http://<bad>"));
    assert!(html.contains("http://&lt;bad&gt;"));
}

#[test]
fn render_audit_html_includes_fix_first_table() {
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snapshot = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Failed {
            error: "offline".to_owned(),
        },
        tls: CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        browser: CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        lighthouse: CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        axe: CollectorOutcome::Skipped {
            reason: "offline".to_owned(),
        },
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let report = analysis::run_all(&snapshot);
    let mut assessment = crate::analysis::assessment::assess_audit_report(&report);
    assessment.fix_first.push(RemediationPriorityItem {
        rank: 1,
        rule_id: "sec.headers.hsts".to_owned(),
        title: "Missing HSTS header".to_owned(),
        scope: crate::analysis::assessment::DefectScope::ConfirmedSharedCause,
        severity: Severity::High,
        confidence: crate::domain::Confidence::High,
        release_blocker: true,
        affected_pages: 1,
        affected_page_pct: 100,
        verification_hint: "Add Strict-Transport-Security".to_owned(),
        sample_locations: vec![],
        priority_score: 100,
    });
    let html = render_audit_html(&report, &assessment);
    assert!(html.contains("<h2>Fix First</h2>"));
    assert!(html.contains("sec.headers.hsts"));
    assert!(html.contains("Missing HSTS header"));
}
