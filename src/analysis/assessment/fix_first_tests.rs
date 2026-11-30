use super::*;
use crate::domain::{
    EvidenceRef, EvidenceSource, Finding, FindingCategory, FindingFingerprint, FindingKind, RuleId,
};

#[test]
fn fix_first_ranks_shared_high_blockers_above_single_page_low_findings() {
    let analysers = vec![
        AnalyserResult {
            dwarf_id: DwarfId::Inhalts,
            findings: vec![Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new("content.low_polish"),
                category: FindingCategory::Content,
                evidence_level: crate::domain::EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Low,
                confidence: Confidence::Medium,
                title: "Minor typography".to_owned(),
                summary: "Minor".to_owned(),
                evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpBody, "line=1")],
                remediation: Some("Polish copy.".to_owned()),
            }],
            checks: vec![],
        },
        AnalyserResult {
            dwarf_id: DwarfId::Sicherheits,
            findings: vec![Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new("sec.headers.hsts"),
                category: FindingCategory::Security,
                evidence_level: crate::domain::EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::High,
                confidence: Confidence::High,
                title: "Missing HSTS header".to_owned(),
                summary: "No HSTS".to_owned(),
                evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpHeaders, "hsts=absent")],
                remediation: Some("Enable HSTS.".to_owned()),
            }],
            checks: vec![],
        },
    ];

    let assessment = assess_from_analysers(&analysers, true, vec![]);
    assert_eq!(assessment.fix_first.len(), 2);
    assert_eq!(assessment.fix_first[0].rank, 1);
    assert_eq!(assessment.fix_first[0].rule_id, "sec.headers.hsts");
    assert!(assessment.fix_first[0].release_blocker);
    assert_eq!(assessment.fix_first[1].rank, 2);
    assert_eq!(assessment.fix_first[1].rule_id, "content.low_polish");
    assert!(!assessment.fix_first[1].release_blocker);
}
