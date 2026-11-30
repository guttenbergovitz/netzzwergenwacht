//! Transport security: HTTPS use and certificate checks.

use crate::domain::{
    CheckStatus, CollectorOutcome, Confidence, EvidenceLevel, EvidenceRef, EvidenceSnapshot,
    EvidenceSource, Finding, FindingCategory, FindingFingerprint, FindingKind, HttpEvidence,
    RuleId, Severity,
};

use super::dom::redacted_url;
use super::{RULE_HTTPS, RULE_TLS_EXPIRY, RULE_TLS_VERIFICATION};

pub(super) fn check_tls_expiry(
    snapshot: &EvidenceSnapshot,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let tls = match &snapshot.tls {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => data,
        CollectorOutcome::Skipped { reason } => {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId::new(RULE_TLS_EXPIRY),
                evidence_level: EvidenceLevel::Source,
                reason: reason.clone(),
            });
            return;
        }
        CollectorOutcome::Failed { error } => {
            checks.push(CheckStatus::Unavailable {
                rule_id: RuleId::new(RULE_TLS_EXPIRY),
                evidence_level: EvidenceLevel::Source,
                reason: format!("TLS certificate unavailable: {error}"),
            });
            return;
        }
    };

    if tls.days_until_expiry < 0 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_TLS_EXPIRY),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Critical,
            confidence: Confidence::High,
            title: "TLS certificate has expired".to_owned(),
            summary: format!(
                "Leaf certificate `{}` expired {} days ago.",
                tls.subject,
                tls.days_until_expiry.abs()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::TlsCertificate,
                format!("days_until_expiry={}", tls.days_until_expiry),
            )],
            remediation: Some("Renew and deploy a valid TLS certificate immediately.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_TLS_EXPIRY),
            evidence_level: EvidenceLevel::Source,
        });
    } else if tls.days_until_expiry < 14 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_TLS_EXPIRY),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!("TLS certificate expires in {} days", tls.days_until_expiry),
            summary: format!("Leaf certificate `{}` expires within 14 days.", tls.subject),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::TlsCertificate,
                format!("days_until_expiry={}", tls.days_until_expiry),
            )],
            remediation: Some("Renew the TLS certificate and verify automated renewal.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_TLS_EXPIRY),
            evidence_level: EvidenceLevel::Source,
        });
    } else if tls.days_until_expiry < 30 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_TLS_EXPIRY),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!("TLS certificate expires in {} days", tls.days_until_expiry),
            summary: format!("Leaf certificate `{}` expires within 30 days.", tls.subject),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::TlsCertificate,
                format!("days_until_expiry={}", tls.days_until_expiry),
            )],
            remediation: Some("Schedule TLS certificate renewal.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_TLS_EXPIRY),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_TLS_EXPIRY),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_tls_verification(
    snapshot: &EvidenceSnapshot,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    match &snapshot.tls {
        CollectorOutcome::Captured { .. } => {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId::new(RULE_TLS_VERIFICATION),
                evidence_level: EvidenceLevel::Source,
            });
        }
        CollectorOutcome::Partial { data, warnings } => {
            let verification_warning = warnings
                .iter()
                .find(|w| w.contains("TLS verification failed"));
            if let Some(warning) = verification_warning {
                findings.push(Finding {
                    fingerprint: FindingFingerprint::default(),
                    rule_id: RuleId::new(RULE_TLS_VERIFICATION),
                    category: FindingCategory::Security,
                    evidence_level: EvidenceLevel::Source,
                    kind: FindingKind::Deterministic,
                    severity: Severity::High,
                    confidence: Confidence::High,
                    title: "TLS certificate failed trust verification".to_owned(),
                    summary: format!(
                        "Leaf certificate `{}` (issuer `{}`, self_signed={}) failed TLS verification: {warning}",
                        data.subject, data.issuer, data.self_signed
                    ),
                    evidence_refs: vec![EvidenceRef::new(
                        EvidenceSource::TlsCertificate,
                        format!("self_signed={}; {warning}", data.self_signed),
                    )],
                    remediation: Some(
                        "Deploy a valid certificate chain signed by a publicly trusted CA matching the target hostname."
                            .to_owned(),
                    ),
                });
                checks.push(CheckStatus::Failed {
                    rule_id: RuleId::new(RULE_TLS_VERIFICATION),
                    evidence_level: EvidenceLevel::Source,
                });
            } else {
                checks.push(CheckStatus::Unavailable {
                    rule_id: RuleId::new(RULE_TLS_VERIFICATION),
                    evidence_level: EvidenceLevel::Source,
                    reason: warnings.join("; "),
                });
            }
        }
        CollectorOutcome::Skipped { reason } => {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId::new(RULE_TLS_VERIFICATION),
                evidence_level: EvidenceLevel::Source,
                reason: reason.clone(),
            });
        }
        CollectorOutcome::Failed { error } => {
            checks.push(CheckStatus::Unavailable {
                rule_id: RuleId::new(RULE_TLS_VERIFICATION),
                evidence_level: EvidenceLevel::Source,
                reason: format!("TLS certificate unavailable: {error}"),
            });
        }
    }
}

pub(super) fn check_https(
    http: &HttpEvidence,
    uses_https: bool,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if uses_https {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_HTTPS),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_HTTPS),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Final response served over unencrypted HTTP".to_owned(),
            summary: format!(
                "Final URL {} does not use HTTPS, exposing traffic to interception.",
                redacted_url(&http.final_url)
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpFinalUrl,
                redacted_url(&http.final_url),
            )],
            remediation: Some(
                "Serve all public traffic over HTTPS with HTTP->HTTPS redirects.".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_HTTPS),
            evidence_level: EvidenceLevel::Source,
        });
    }
}
