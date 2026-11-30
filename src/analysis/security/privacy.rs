//! Consent and tracking checks over browser-observed signals.

use crate::analysis::document::DocumentObservations;
use crate::domain::{
    CheckStatus, CollectorOutcome, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding,
    FindingCategory, FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};

use super::{
    RULE_ANALYTICS_WITHOUT_CONSENT, RULE_CONSENT_ASYMMETRY, RULE_CONSENT_WIRING,
    RULE_PRIVACY_STORAGE, RULE_PRIVACY_THIRD_PARTY_FLOW, RULE_REJECT_INEFFECTIVE,
    RULE_TRACKING_NO_BANNER,
};

/// Reports observed consent-API wiring and analytics platforms without observed
/// consent wiring, both from Source-level evidence only.
///
/// Marker counts and script signatures are observations of source text. The
/// "without consent wiring" finding is explicitly scoped to what the source
/// reveals: server-side or rendered-only consent gating cannot be ruled out.
pub(super) fn check_analytics_consent_wiring(
    http: &HttpEvidence,
    doc: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    use crate::analysis::technology::{TechnologyCategory, detect};

    let detected = detect(Some(http), Some(doc));
    let analytics: Vec<&str> = detected
        .iter()
        .filter(|m| m.category == TechnologyCategory::Analytics)
        .map(|m| m.technology)
        .collect();
    let consent_platforms: Vec<&str> = detected
        .iter()
        .filter(|m| m.category == TechnologyCategory::Consent)
        .map(|m| m.technology)
        .collect();
    let wiring = &doc.consent_wiring;

    if wiring.total() > 0 {
        let mut signals: Vec<String> = Vec::new();
        if wiring.tcf_api > 0 {
            signals.push(format!("`__tcfapi` ({} refs)", wiring.tcf_api));
        }
        if wiring.gtag_consent > 0 {
            signals.push(format!("gtag consent calls ({})", wiring.gtag_consent));
        }
        if wiring.data_layer > 0 {
            signals.push(format!("`dataLayer` refs ({})", wiring.data_layer));
        }
        if wiring.consent_mode > 0 {
            signals.push(format!("`consentMode` keys ({})", wiring.consent_mode));
        }
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CONSENT_WIRING),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Info,
            confidence: Confidence::High,
            title: "Consent wiring observed in inline scripts".to_owned(),
            summary: format!(
                "Executable inline scripts reference consent APIs ({}). This observes wiring \
                 code only; it does not verify that consent is actually gated.",
                signals.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("consent_wiring={}", signals.join("; ")),
            )],
            remediation: None,
        });
    }
    checks.push(CheckStatus::Passed {
        rule_id: RuleId::new(RULE_CONSENT_WIRING),
        evidence_level: EvidenceLevel::Source,
    });

    if !analytics.is_empty() && consent_platforms.is_empty() && wiring.total() == 0 {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_ANALYTICS_WITHOUT_CONSENT),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::Low,
            title: "Analytics detected without observed consent wiring".to_owned(),
            summary: format!(
                "Source-level signals indicate {} in use, but no consent-platform script \
                 signature and no inline consent-API markers were observed. This is a \
                 source-level absence only: server-side or rendered-only consent gating \
                 cannot be ruled out, and this finding is not a legal compliance verdict.",
                analytics.join(", ")
            ),
            evidence_refs: vec![
                EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    format!("analytics_detected={}", analytics.join(",")),
                ),
                EvidenceRef::new(
                    EvidenceSource::HttpBody,
                    "consent_platform=unobserved; consent_wiring=unobserved (source level)".to_owned(),
                ),
            ],
            remediation: Some(
                "If the site serves consent-regulated audiences, verify consent gating with a \
                 rendered audit (`--browser`); rendered privacy checks are the deeper source of truth."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_ANALYTICS_WITHOUT_CONSENT),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_ANALYTICS_WITHOUT_CONSENT),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_privacy_browser_signals(
    browser: &CollectorOutcome<crate::domain::BrowserEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let data = match browser {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => data,
        CollectorOutcome::Skipped { reason } => {
            for rule in [
                RULE_PRIVACY_STORAGE,
                RULE_PRIVACY_THIRD_PARTY_FLOW,
                RULE_CONSENT_ASYMMETRY,
                RULE_TRACKING_NO_BANNER,
                RULE_REJECT_INEFFECTIVE,
            ] {
                checks.push(CheckStatus::Skipped {
                    rule_id: RuleId::new((*rule).to_owned()),
                    evidence_level: EvidenceLevel::Rendered,
                    reason: reason.clone(),
                });
            }
            return;
        }
        CollectorOutcome::Failed { error } => {
            for rule in [
                RULE_PRIVACY_STORAGE,
                RULE_PRIVACY_THIRD_PARTY_FLOW,
                RULE_CONSENT_ASYMMETRY,
                RULE_TRACKING_NO_BANNER,
                RULE_REJECT_INEFFECTIVE,
            ] {
                checks.push(CheckStatus::Skipped {
                    rule_id: RuleId::new((*rule).to_owned()),
                    evidence_level: EvidenceLevel::Rendered,
                    reason: error.clone(),
                });
            }
            return;
        }
    };

    if let Some(storage) = &data.storage_summary {
        let total = storage.local_storage_keys
            + storage.session_storage_keys
            + storage.document_cookie_count;
        if total > 0 {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_PRIVACY_STORAGE),
                category: FindingCategory::Security,
                evidence_level: EvidenceLevel::Rendered,
                kind: FindingKind::Deterministic,
                severity: Severity::Info,
                confidence: Confidence::High,
                title: format!("Client-side storage/cookies populated before consent ({total})"),
                summary: format!(
                    "Fresh browser session observed {} localStorage key(s), {} sessionStorage key(s), and {} document.cookie entry(ies) prior to consent interaction.",
                    storage.local_storage_keys,
                    storage.session_storage_keys,
                    storage.document_cookie_count
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::BrowserRuntime,
                    format!(
                        "local_storage={};session_storage={};doc_cookies={}",
                        storage.local_storage_keys,
                        storage.session_storage_keys,
                        storage.document_cookie_count
                    ),
                )],
                remediation: Some(
                    "Verify whether observed storage keys and cookies are strictly necessary or require prior consent."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::Failed {
                rule_id: RuleId::new(RULE_PRIVACY_STORAGE),
                evidence_level: EvidenceLevel::Rendered,
            });
        } else {
            checks.push(CheckStatus::Passed {
                rule_id: RuleId::new(RULE_PRIVACY_STORAGE),
                evidence_level: EvidenceLevel::Rendered,
            });
        }
    } else {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_PRIVACY_STORAGE),
            evidence_level: EvidenceLevel::Rendered,
            reason: "browser storage summary unavailable".to_owned(),
        });
    }

    check_privacy_tracker_requests(data, findings, checks);
}

pub(super) fn check_privacy_tracker_requests(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const TRACKER_HOSTS: &[&str] = &[
        "googletagmanager.com",
        "google-analytics.com",
        "doubleclick.net",
        "connect.facebook.net",
        "hotjar.com",
        "clarity.ms",
        "segment.com",
        "mixpanel.com",
    ];
    let tracker_hits: Vec<&str> = data
        .resources
        .iter()
        .filter_map(|r| {
            let lower = r.url.to_ascii_lowercase();
            TRACKER_HOSTS.iter().copied().find(|h| lower.contains(h))
        })
        .collect();
    if tracker_hits.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_PRIVACY_THIRD_PARTY_FLOW),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        let mut unique: Vec<&str> = tracker_hits;
        unique.sort_unstable();
        unique.dedup();
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_PRIVACY_THIRD_PARTY_FLOW),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!(
                "Third-party tracking requests before consent ({})",
                unique.len()
            ),
            summary: format!(
                "Fresh browser session contacted third-party tracking/analytics origin(s): {}.",
                unique.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("tracking_origins={}", unique.join(",")),
            )],
            remediation: Some(
                "Gate non-essential third-party tracking requests behind explicit user consent."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_PRIVACY_THIRD_PARTY_FLOW),
            evidence_level: EvidenceLevel::Rendered,
        });
    }

    check_consent_banner_signals(data, findings, checks);
}

pub(super) fn check_consent_banner_signals(
    data: &crate::domain::BrowserEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(banner) = data.consent_banner.as_ref() else {
        for rule in [
            RULE_CONSENT_ASYMMETRY,
            RULE_TRACKING_NO_BANNER,
            RULE_REJECT_INEFFECTIVE,
        ] {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId::new((*rule).to_owned()),
                evidence_level: EvidenceLevel::Rendered,
                reason: "consent banner probe unavailable".to_owned(),
            });
        }
        return;
    };

    if !banner.banner_detected {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_CONSENT_ASYMMETRY),
            evidence_level: EvidenceLevel::Rendered,
            reason: "no consent banner detected".to_owned(),
        });
    } else if banner.has_accept_action && !banner.has_reject_action {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CONSENT_ASYMMETRY),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            title: "Consent banner offers Accept without visible Reject option".to_owned(),
            summary: "Observed a visible consent banner with an accept button but no reject/decline button.".to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                "consent_banner=detected;accept=true;reject=false",
            )],
            remediation: Some(
                "Provide an equally prominent Reject/Essential-Only button alongside Accept."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_CONSENT_ASYMMETRY),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_CONSENT_ASYMMETRY),
            evidence_level: EvidenceLevel::Rendered,
        });
    }

    let has_cookies_or_storage = data
        .storage_summary
        .as_ref()
        .is_some_and(|s| s.document_cookie_count > 0 || s.local_storage_keys > 0);
    if !banner.banner_detected && has_cookies_or_storage {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_TRACKING_NO_BANNER),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Rendered,
            kind: FindingKind::Deterministic,
            severity: Severity::Info,
            confidence: Confidence::Low,
            title: "Cookies or localStorage populated without visible consent banner".to_owned(),
            summary: "Fresh session populated cookies or localStorage without any detected consent banner (not necessarily tracking).".to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                "consent_banner=absent;storage_or_cookies=present",
            )],
            remediation: Some(
                "Verify whether non-essential cookies/storage require prior user consent under GDPR/ePrivacy."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_TRACKING_NO_BANNER),
            evidence_level: EvidenceLevel::Rendered,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_TRACKING_NO_BANNER),
            evidence_level: EvidenceLevel::Rendered,
        });
    }

    check_reject_consent_probe(banner, data.storage_summary.as_ref(), findings, checks);
}

pub(super) fn check_reject_consent_probe(
    banner: &crate::domain::ConsentBannerObs,
    pre_storage: Option<&crate::domain::PrivacyStorageSummary>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if banner.banner_dismissed_after_reject.is_none() {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_REJECT_INEFFECTIVE),
            evidence_level: EvidenceLevel::Behavioural,
            reason: "no clickable reject consent action observed".to_owned(),
        });
        return;
    }

    let pre_cookies = pre_storage.map_or(0, |s| s.document_cookie_count);
    let pre_ls = pre_storage.map_or(0, |s| s.local_storage_keys);
    let cookies_grew = banner
        .cookies_after_reject
        .is_some_and(|after| after > pre_cookies);
    let ls_grew = banner
        .local_storage_after_reject
        .is_some_and(|after| after > pre_ls);
    let not_dismissed = banner.banner_dismissed_after_reject == Some(false);

    if not_dismissed || cookies_grew || ls_grew {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_REJECT_INEFFECTIVE),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Behavioural,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Reject consent action failed to suppress storage or dismiss banner".to_owned(),
            summary: format!(
                "Clicking Reject produced dismissed={:?}, cookies_before={pre_cookies} -> after={:?}, local_storage_before={pre_ls} -> after={:?}.",
                banner.banner_dismissed_after_reject,
                banner.cookies_after_reject,
                banner.local_storage_after_reject,
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!(
                    "reject_probe=attempted;dismissed={:?};cookies_after={:?};ls_after={:?}",
                    banner.banner_dismissed_after_reject,
                    banner.cookies_after_reject,
                    banner.local_storage_after_reject,
                ),
            )],
            remediation: Some(
                "Ensure the Reject action immediately dismisses the banner without writing tracking cookies or localStorage."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_REJECT_INEFFECTIVE),
            evidence_level: EvidenceLevel::Behavioural,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_REJECT_INEFFECTIVE),
            evidence_level: EvidenceLevel::Behavioural,
        });
    }
}
