use super::*;
use crate::domain::{
    EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory, FindingFingerprint,
    FindingKind, RuleId,
};

fn finding(rule: &str, category: FindingCategory, severity: Severity) -> Finding {
    Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(rule.to_owned()),
        category,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity,
        confidence: crate::domain::Confidence::High,
        title: "Test finding".to_owned(),
        summary: "Summary".to_owned(),
        evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpHeaders, "observed")],
        remediation: Some("Fix it".to_owned()),
    }
}

#[test]
fn critical_finding_causes_fail_and_never_hides_behind_other_passes() {
    let analysers = vec![
        AnalyserResult {
            dwarf_id: DwarfId::Netz,
            checks: vec![CheckStatus::passed(
                "net.http.status",
                EvidenceLevel::Source,
            )],
            findings: vec![],
        },
        AnalyserResult {
            dwarf_id: DwarfId::Sicherheits,
            checks: vec![CheckStatus::failed(
                "sec.headers.csp",
                EvidenceLevel::Source,
            )],
            findings: vec![finding(
                "sec.headers.csp",
                FindingCategory::Security,
                Severity::High,
            )],
        },
    ];

    let assessment = assess_from_analysers(&analysers, true, vec![]);
    assert_eq!(assessment.overall_verdict, DomainVerdict::Fail);
    let sec = assessment
        .domains
        .iter()
        .find(|d| d.domain == QualityDomain::SurfaceSecurity)
        .expect("security domain");
    assert_eq!(sec.verdict, DomainVerdict::Fail);
    assert_eq!(sec.critical_high_count, 1);
}

#[test]
fn failed_http_forces_evidence_coverage_insufficient() {
    let assessment = assess_from_analysers(&[], false, vec![]);
    assert_eq!(
        assessment.overall_verdict,
        DomainVerdict::InsufficientEvidence
    );
    let cov = assessment
        .domains
        .iter()
        .find(|d| d.domain == QualityDomain::EvidenceCoverage)
        .expect("coverage domain");
    assert_eq!(cov.verdict, DomainVerdict::InsufficientEvidence);
}

fn snapshot_with_http_and_browser(
    http: CollectorOutcome<crate::domain::HttpEvidence>,
    browser: CollectorOutcome<crate::domain::BrowserEvidence>,
) -> crate::domain::EvidenceSnapshot {
    crate::domain::EvidenceSnapshot {
        target: crate::domain::AuditTarget::parse(
            "https://example.org/",
            crate::domain::TargetPolicy::PublicOnly,
        )
        .expect("valid target"),
        captured_at_unix_secs: 1_700_000_000,
        http,
        tls: CollectorOutcome::default(),
        browser,
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

fn domain_verdict(assessment: &QualityAssessment, domain: QualityDomain) -> DomainVerdict {
    assessment
        .domains
        .iter()
        .find(|d| d.domain == domain)
        .expect("every domain is assessed")
        .verdict
}

#[test]
fn a_domain_whose_checks_never_ran_is_not_evaluated_and_never_passes() {
    let analysers = vec![AnalyserResult {
        dwarf_id: DwarfId::Zugaenglichkeits,
        checks: vec![CheckStatus::skipped(
            "a11y.axe.violations",
            EvidenceLevel::Rendered,
            "axe-core not installed".to_owned(),
        )],
        findings: vec![],
    }];

    let assessment = assess_from_analysers(&analysers, true, vec![]);
    assert_eq!(
        domain_verdict(&assessment, QualityDomain::Accessibility),
        DomainVerdict::NotEvaluated,
        "skipped checks mean the domain was not evaluated, not that evidence was insufficient"
    );
    assert_eq!(
        assessment.overall_verdict,
        DomainVerdict::InsufficientEvidence,
        "an unevaluated domain still stops the aggregate from passing"
    );
}

#[test]
fn a_domain_with_some_results_and_skipped_checks_is_insufficient_evidence() {
    let analysers = vec![AnalyserResult {
        dwarf_id: DwarfId::Zugaenglichkeits,
        checks: vec![CheckStatus::skipped(
            "a11y.axe.violations",
            EvidenceLevel::Rendered,
            "axe-core not installed".to_owned(),
        )],
        findings: vec![finding(
            "a11y.img.alt",
            FindingCategory::Accessibility,
            Severity::Medium,
        )],
    }];

    let assessment = assess_from_analysers(&analysers, true, vec![]);
    assert_eq!(
        domain_verdict(&assessment, QualityDomain::Accessibility),
        DomainVerdict::InsufficientEvidence
    );
}

#[test]
fn a_failed_primary_collection_is_an_execution_error_not_insufficient_evidence() {
    let snapshot = snapshot_with_http_and_browser(
        CollectorOutcome::Failed {
            error: "connection refused".to_owned(),
        },
        CollectorOutcome::default(),
    );
    let report = crate::analysis::run_all(&snapshot);
    let assessment = assess_audit_report(&report);

    assert_eq!(assessment.overall_verdict, DomainVerdict::ExecutionError);
    assert_eq!(
        domain_verdict(&assessment, QualityDomain::EvidenceCoverage),
        DomainVerdict::ExecutionError
    );
    assert!(
        assessment
            .limitations
            .iter()
            .any(|limitation| limitation.contains("http")),
        "the failed source is named: {:?}",
        assessment.limitations
    );
}

#[test]
fn a_skipped_primary_collection_is_a_coverage_gap_not_an_execution_error() {
    let snapshot = snapshot_with_http_and_browser(
        CollectorOutcome::Skipped {
            reason: "disabled".to_owned(),
        },
        CollectorOutcome::default(),
    );
    let assessment = assess_audit_report(&crate::analysis::run_all(&snapshot));

    assert_eq!(
        assessment.overall_verdict,
        DomainVerdict::InsufficientEvidence
    );
    assert!(
        assessment
            .domains
            .iter()
            .all(|d| d.verdict != DomainVerdict::ExecutionError),
        "a skipped collector is never reported as a fault"
    );
}

#[test]
fn a_failed_browser_only_marks_the_domains_that_depend_on_it() {
    let snapshot = snapshot_with_http_and_browser(
        CollectorOutcome::Skipped {
            reason: "not needed for this probe".to_owned(),
        },
        CollectorOutcome::Failed {
            error: "chromium crashed".to_owned(),
        },
    );
    let assessment = assess_audit_report(&crate::analysis::run_all(&snapshot));

    assert_eq!(
        domain_verdict(&assessment, QualityDomain::RuntimeStability),
        DomainVerdict::ExecutionError
    );
    assert_ne!(
        domain_verdict(&assessment, QualityDomain::Accessibility),
        DomainVerdict::ExecutionError,
        "accessibility does not depend on the browser"
    );
}

#[test]
fn the_aggregate_never_hides_a_failure_and_ranks_faults_above_gaps() {
    use DomainVerdict::{
        ExecutionError, Fail, InsufficientEvidence, NotApplicable, NotEvaluated, Pass, Waived,
    };
    let aggregate = |verdicts: &[DomainVerdict], incomplete: bool| {
        aggregate_verdict(verdicts.iter().copied(), incomplete)
    };

    assert_eq!(aggregate(&[], false), Pass);
    assert_eq!(aggregate(&[Pass, NotApplicable, Waived], false), Pass);
    assert_eq!(
        aggregate(&[Pass, NotEvaluated], false),
        InsufficientEvidence
    );
    assert_eq!(aggregate(&[Pass], true), InsufficientEvidence);
    assert_eq!(
        aggregate(&[InsufficientEvidence, ExecutionError], false),
        ExecutionError
    );
    assert_eq!(
        aggregate(&[ExecutionError, Fail, NotEvaluated], true),
        Fail,
        "a confirmed defect is never hidden by an audit fault"
    );
}

#[test]
fn only_missing_evidence_verdicts_lack_evidence() {
    use DomainVerdict::{
        ExecutionError, Fail, InsufficientEvidence, NotApplicable, NotEvaluated, Pass, Waived,
    };
    for verdict in [InsufficientEvidence, NotEvaluated, ExecutionError] {
        assert!(verdict.lacks_evidence(), "{verdict:?}");
    }
    for verdict in [Pass, Fail, NotApplicable, Waived] {
        assert!(!verdict.lacks_evidence(), "{verdict:?}");
    }
}

#[test]
fn every_verdict_has_a_distinct_badge() {
    use DomainVerdict::{
        ExecutionError, Fail, InsufficientEvidence, NotApplicable, NotEvaluated, Pass, Waived,
    };
    let badges: std::collections::BTreeSet<_> = [
        Pass,
        Fail,
        InsufficientEvidence,
        NotApplicable,
        Waived,
        NotEvaluated,
        ExecutionError,
    ]
    .into_iter()
    .map(DomainVerdict::badge)
    .collect();
    assert_eq!(badges.len(), 7);
}

#[test]
fn new_verdicts_serialise_in_snake_case() {
    assert_eq!(
        serde_json::to_string(&DomainVerdict::NotEvaluated).expect("serialise"),
        "\"not_evaluated\""
    );
    assert_eq!(
        serde_json::to_string(&DomainVerdict::ExecutionError).expect("serialise"),
        "\"execution_error\""
    );
}

#[test]
fn one_passed_check_with_many_unavailable_checks_never_yields_domain_pass() {
    let mut checks = vec![CheckStatus::passed(
        "sec.headers.csp",
        EvidenceLevel::Source,
    )];
    for index in 0..20 {
        checks.push(CheckStatus::unavailable(
            format!("sec.test.unavailable.{index}"),
            EvidenceLevel::Source,
            "required instrument binary missing".to_owned(),
        ));
    }
    let analysers = vec![AnalyserResult {
        dwarf_id: DwarfId::Sicherheits,
        checks,
        findings: vec![],
    }];

    let assessment = assess_from_analysers(&analysers, true, vec![]);
    assert_eq!(
        domain_verdict(&assessment, QualityDomain::SurfaceSecurity),
        DomainVerdict::InsufficientEvidence
    );
    assert_eq!(
        assessment.overall_verdict,
        DomainVerdict::InsufficientEvidence
    );
}

#[test]
fn policy_skipped_checks_do_not_block_domain_pass_when_checks_ran() {
    let analysers = vec![AnalyserResult {
        dwarf_id: DwarfId::Sicherheits,
        checks: vec![
            CheckStatus::passed("sec.headers.csp", EvidenceLevel::Source),
            CheckStatus::skipped(
                "sec.optional.external",
                EvidenceLevel::Source,
                "disabled by policy".to_owned(),
            ),
        ],
        findings: vec![],
    }];

    let assessment = assess_from_analysers(&analysers, true, vec![]);
    let sec = assessment
        .domains
        .iter()
        .find(|d| d.domain == QualityDomain::SurfaceSecurity)
        .expect("security domain assessed");
    assert_eq!(sec.verdict, DomainVerdict::Pass);
    assert_eq!(sec.checks_unavailable, 1);
}

#[test]
fn unavailable_browser_is_coverage_gap_never_execution_error_or_overall_pass() {
    use crate::domain::{HttpEvidence, Measurement, MeasurementUnit};
    let http = CollectorOutcome::Captured {
        data: HttpEvidence {
            final_url: "https://example.org/".to_owned(),
            status_code: 200,
            redirect_chain: Vec::new(),
            headers: Vec::new(),
            elapsed_ms: Measurement::Measured {
                value: 10,
                unit: MeasurementUnit::Milliseconds,
            },
            body_bytes: 0,
            body_truncated: false,
            body_text: String::new(),
        },
    };
    let snapshot = snapshot_with_http_and_browser(
        http,
        CollectorOutcome::Unavailable {
            reason: "Chromium binary not installed".to_owned(),
        },
    );
    let report = crate::analysis::run_all(&snapshot);
    let assessment = assess_audit_report(&report);

    assert_ne!(assessment.overall_verdict, DomainVerdict::Pass);
    assert!(
        assessment
            .domains
            .iter()
            .all(|d| d.verdict != DomainVerdict::ExecutionError),
        "an unavailable binary is a capability gap, not an execution fault: {assessment:?}"
    );
    assert_eq!(
        assessment.overall_verdict,
        DomainVerdict::InsufficientEvidence
    );
}

#[test]
fn failed_browser_never_leaves_browser_dependent_domain_at_pass() {
    use crate::domain::{HttpEvidence, Measurement, MeasurementUnit};
    let http = CollectorOutcome::Captured {
        data: HttpEvidence {
            final_url: "https://example.org/".to_owned(),
            status_code: 200,
            redirect_chain: Vec::new(),
            headers: Vec::new(),
            elapsed_ms: Measurement::Measured {
                value: 10,
                unit: MeasurementUnit::Milliseconds,
            },
            body_bytes: 0,
            body_truncated: false,
            body_text: String::new(),
        },
    };
    let snapshot = snapshot_with_http_and_browser(
        http,
        CollectorOutcome::Failed {
            error: "browser crashed".to_owned(),
        },
    );
    let report = crate::analysis::run_all(&snapshot);
    let assessment = assess_audit_report(&report);

    for domain in [
        QualityDomain::RuntimeStability,
        QualityDomain::VisualQuality,
        QualityDomain::Performance,
    ] {
        assert_ne!(
            domain_verdict(&assessment, domain),
            DomainVerdict::Pass,
            "domain {domain:?} depends on a failed browser and must not pass"
        );
    }
}
