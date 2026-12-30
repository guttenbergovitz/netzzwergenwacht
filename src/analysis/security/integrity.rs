//! Site integrity indicators: user-agent divergence and inline injection.

use crate::analysis::document::DocumentObservations;
use crate::analysis::header_value;
use crate::domain::{
    CheckStatus, CollectorOutcome, Confidence, EvidenceLevel, EvidenceRef, EvidenceSnapshot,
    EvidenceSource, Finding, FindingCategory, FindingFingerprint, FindingKind, HttpEvidence,
    RuleId, Severity,
};

use super::{RULE_INLINE_INJECTION_INDICATORS, RULE_UA_CLOAKING_INDICATOR};

fn ua_no_divergence_status(
    rule_id: RuleId,
    comparisons: &[crate::domain::UserAgentComparison],
    partial_warnings: Option<&[String]>,
) -> CheckStatus {
    if let Some(warnings) = partial_warnings {
        let detail = if warnings.is_empty() {
            "user-agent comparison was partial; uncaptured profiles cannot prove parity".to_owned()
        } else {
            warnings.join("; ")
        };
        CheckStatus::unavailable(rule_id, EvidenceLevel::Source, detail)
    } else if comparisons.iter().any(|c| c.status_code.is_none()) {
        CheckStatus::unavailable(
            rule_id,
            EvidenceLevel::Source,
            "one or more user-agent profiles returned no HTTP status".to_owned(),
        )
    } else {
        CheckStatus::passed(rule_id, EvidenceLevel::Source)
    }
}

/// Evaluates bounded cross-UA response comparison captures (ADR 0035).
///
/// Divergent responses are reported as evidence of cloaking-like behaviour,
/// never as proof of intent or compromise.
pub(super) fn check_site_integrity_ua_divergence(
    snapshot: &EvidenceSnapshot,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let rule_id = RuleId::new(RULE_UA_CLOAKING_INDICATOR);
    let (comparisons, partial_warnings) = match &snapshot.user_agent_comparisons {
        CollectorOutcome::Captured { data } => (data, None),
        CollectorOutcome::Partial { data, warnings } => (data, Some(warnings.as_slice())),
        CollectorOutcome::Skipped { reason } => {
            checks.push(CheckStatus::skipped(
                rule_id,
                EvidenceLevel::Source,
                reason.clone(),
            ));
            return;
        }
        CollectorOutcome::Unavailable { reason } => {
            checks.push(CheckStatus::unavailable(
                rule_id,
                EvidenceLevel::Source,
                reason.clone(),
            ));
            return;
        }
        CollectorOutcome::Failed { error } => {
            checks.push(CheckStatus::unavailable(
                rule_id,
                EvidenceLevel::Source,
                format!("user-agent comparison failed: {error}"),
            ));
            return;
        }
    };

    if comparisons.is_empty() {
        checks.push(CheckStatus::skipped(
            rule_id,
            EvidenceLevel::Source,
            "no user-agent comparison profiles were captured".to_owned(),
        ));
        return;
    }

    let divergent: Vec<&crate::domain::UserAgentComparison> = comparisons
        .iter()
        .filter(|c| c.cloaking_suspected)
        .collect();
    if divergent.is_empty() {
        checks.push(ua_no_divergence_status(
            rule_id,
            comparisons,
            partial_warnings,
        ));
        return;
    }

    let refs: Vec<EvidenceRef> = divergent
        .iter()
        .map(|c| {
            EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!(
                    "profile={:?};status={:?};body_bytes={}",
                    c.profile, c.status_code, c.body_bytes
                ),
            )
        })
        .collect();
    let profiles: Vec<String> = divergent
        .iter()
        .map(|c| format!("{:?}", c.profile))
        .collect();

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: rule_id.clone(),
        category: FindingCategory::Security,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        title: "Responses differ across declared user-agent profiles".to_owned(),
        summary: format!(
            "Observed response divergence across declared user-agent profiles ({}) — evidence of cloaking-like behaviour, not proof of intent.",
            profiles.join(", ")
        ),
        evidence_refs: refs,
        remediation: Some(
            "Verify whether content differences across user-agent profiles (crawlers, AI agents, browsers) are intentional.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Source));
}

/// Passively matches bounded inline-injection and redirect indicators (ADR 0035).
///
/// Reports matched indicator names and confidence only; never emits compromise,
/// phishing, or malicious verdicts.
pub(super) fn check_site_integrity_inline_indicators(
    http: &HttpEvidence,
    obs: Option<&DocumentObservations>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let rule_id = RuleId::new(RULE_INLINE_INJECTION_INDICATORS);
    let is_html = header_value(http, "content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"));
    if !is_html || http.body_truncated {
        checks.push(CheckStatus::Skipped {
            rule_id,
            evidence_level: EvidenceLevel::Source,
            reason: if http.body_truncated {
                "HTTP response body was truncated; passive indicator scan skipped".to_owned()
            } else {
                "response is not text/html".to_owned()
            },
        });
        return;
    }

    // The shared parse is reused when present; parsing the body again is only the fallback for
    // callers that run the analyser without a document.
    let owned;
    let doc = if let Some(doc) = obs {
        doc
    } else {
        owned = DocumentObservations::from_html(&http.body_text);
        &owned
    };
    let indicators = collect_inline_integrity_indicators(http, doc);
    if indicators.is_empty() {
        checks.push(CheckStatus::passed(rule_id, EvidenceLevel::Source));
        return;
    }

    let confidence = if indicators.len() >= 2 {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    let refs: Vec<EvidenceRef> = indicators
        .iter()
        .map(|ind| EvidenceRef::new(EvidenceSource::HttpBody, (*ind).to_owned()))
        .collect();

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: rule_id.clone(),
        category: FindingCategory::Security,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Heuristic,
        severity: Severity::Medium,
        confidence,
        title: format!(
            "Site-integrity indicators matched ({} passive signal(s))",
            indicators.len()
        ),
        summary: format!(
            "Passive HTML inspection matched {} site-integrity indicator(s): {}. \
             Indicator matches are heuristic signals only and do not establish compromise or intent.",
            indicators.len(),
            indicators.join(", ")
        ),
        evidence_refs: refs,
        remediation: Some(
            "Inspect the flagged inline scripts, hidden frames, or cross-origin meta-refresh directives in the source HTML.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(rule_id, EvidenceLevel::Source));
}

/// `true` when `haystack` contains `needle` (given in lower case), ignoring ASCII case.
///
/// Scans the bytes in place so a megabyte-sized body is not copied just to lowercase it.
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Collects passive site-integrity indicator labels from the response and its parsed document.
///
/// The document is the shared parse, not a second one. Only the first
/// `<meta http-equiv="refresh">` is considered, which is the one a browser acts on.
pub(super) fn collect_inline_integrity_indicators(
    http: &HttpEvidence,
    doc: &DocumentObservations,
) -> Vec<&'static str> {
    let mut indicators = Vec::new();

    if [
        "eval(atob(",
        "function(atob(",
        "eval(unescape(",
        "document.write(unescape(",
    ]
    .iter()
    .any(|needle| contains_ignore_ascii_case(&http.body_text, needle))
    {
        indicators.push("obfuscated_inline_eval_decode");
    }

    if doc.hidden_or_zero_size_iframes > 0 {
        indicators.push("hidden_or_zero_size_iframe");
    }

    let origin_host = url::Url::parse(&http.final_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
    let has_cross_origin_refresh = doc
        .meta_refresh
        .as_deref()
        .and_then(extract_meta_refresh_url)
        .and_then(|u| url::Url::parse(&u).ok())
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|host| origin_host.as_deref() != Some(host.as_str()));
    if has_cross_origin_refresh {
        indicators.push("cross_origin_meta_refresh");
    }

    indicators
}

/// Extracts the target URL from a `<meta http-equiv="refresh" content="...">` value.
pub(super) fn extract_meta_refresh_url(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let idx = lower.find("url=")?;
    let raw = content[idx + 4..].trim().trim_matches(&['\'', '"'][..]);
    if raw.is_empty() {
        None
    } else {
        Some(raw.to_owned())
    }
}
