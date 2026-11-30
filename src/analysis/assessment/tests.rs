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
            checks: vec![CheckStatus::Passed {
                rule_id: RuleId::new("net.http.status"),
                evidence_level: EvidenceLevel::Source,
            }],
            findings: vec![],
        },
        AnalyserResult {
            dwarf_id: DwarfId::Sicherheits,
            checks: vec![CheckStatus::Failed {
                rule_id: RuleId::new("sec.headers.csp"),
                evidence_level: EvidenceLevel::Source,
            }],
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
fn skipped_checks_produce_insufficient_evidence_never_pass() {
    let analysers = vec![AnalyserResult {
        dwarf_id: DwarfId::Zugaenglichkeits,
        checks: vec![CheckStatus::Skipped {
            rule_id: RuleId::new("a11y.axe.violations"),
            evidence_level: EvidenceLevel::Rendered,
            reason: "axe-core not installed".to_owned(),
        }],
        findings: vec![],
    }];

    let assessment = assess_from_analysers(&analysers, true, vec![]);
    assert_eq!(
        assessment.overall_verdict,
        DomainVerdict::InsufficientEvidence
    );
    let a11y = assessment
        .domains
        .iter()
        .find(|d| d.domain == QualityDomain::Accessibility)
        .expect("a11y domain");
    assert_eq!(a11y.verdict, DomainVerdict::InsufficientEvidence);
    assert_eq!(a11y.checks_unavailable, 1);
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

#[test]
fn health_score_excludes_unobserved_checks_and_computes_grade() {
    let skipped_only = vec![AnalyserResult {
        dwarf_id: DwarfId::Zugaenglichkeits,
        checks: vec![CheckStatus::Skipped {
            rule_id: RuleId::new("a11y.axe.violations"),
            evidence_level: EvidenceLevel::Rendered,
            reason: "axe unavailable".to_owned(),
        }],
        findings: vec![],
    }];
    let empty_score = compute_health_score(&skipped_only);
    assert!(matches!(
        empty_score.overall_score,
        Measurement::Unavailable { .. }
    ));
    assert_eq!(empty_score.grade, None);
    assert_eq!(empty_score.observed_checks, 0);
    assert_eq!(empty_score.unobserved_checks, 1);

    let mixed = vec![
        AnalyserResult {
            dwarf_id: DwarfId::Netz,
            checks: vec![
                CheckStatus::Passed {
                    rule_id: RuleId::new("netz.http.status"),
                    evidence_level: EvidenceLevel::Source,
                },
                CheckStatus::Passed {
                    rule_id: RuleId::new("netz.http.redirects"),
                    evidence_level: EvidenceLevel::Source,
                },
            ],
            findings: vec![],
        },
        AnalyserResult {
            dwarf_id: DwarfId::Sicherheits,
            checks: vec![
                CheckStatus::Passed {
                    rule_id: RuleId::new("sec.tls.expiry"),
                    evidence_level: EvidenceLevel::Source,
                },
                CheckStatus::Failed {
                    rule_id: RuleId::new("sec.headers.csp"),
                    evidence_level: EvidenceLevel::Source,
                },
            ],
            findings: vec![finding(
                "sec.headers.csp",
                FindingCategory::Security,
                Severity::High,
            )],
        },
        AnalyserResult {
            dwarf_id: DwarfId::Zugaenglichkeits,
            checks: vec![CheckStatus::Skipped {
                rule_id: RuleId::new("a11y.axe.violations"),
                evidence_level: EvidenceLevel::Rendered,
                reason: "browser skipped".to_owned(),
            }],
            findings: vec![],
        },
    ];

    let summary = compute_health_score(&mixed);
    assert_eq!(summary.observed_checks, 4);
    assert_eq!(summary.unobserved_checks, 1);
    assert_eq!(summary.coverage_pct, 80);
    assert!(matches!(
        summary.overall_score,
        Measurement::Measured { value, .. } if value > 0 && value < 100
    ));
    assert!(summary.grade.is_some());

    let a11y_group = summary
        .group_scores
        .iter()
        .find(|g| g.domain == QualityDomain::Accessibility)
        .expect("a11y group");
    assert!(matches!(a11y_group.score, Measurement::Unavailable { .. }));
    assert_eq!(a11y_group.grade, None);
}
