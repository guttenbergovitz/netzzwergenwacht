//! Site integrity indicators: user-agent divergence and inline injection.

use crate::analysis::header_value;
use crate::domain::{
    CheckStatus, CollectorOutcome, Confidence, EvidenceLevel, EvidenceRef, EvidenceSnapshot,
    EvidenceSource, Finding, FindingCategory, FindingFingerprint, FindingKind, HttpEvidence,
    RuleId, Severity,
};

use super::{RULE_INLINE_INJECTION_INDICATORS, RULE_UA_CLOAKING_INDICATOR};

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
    let comparisons = match &snapshot.user_agent_comparisons {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => data,
        CollectorOutcome::Skipped { reason } => {
            checks.push(CheckStatus::Skipped {
                rule_id,
                evidence_level: EvidenceLevel::Source,
                reason: reason.clone(),
            });
            return;
        }
        CollectorOutcome::Failed { error } => {
            checks.push(CheckStatus::Unavailable {
                rule_id,
                evidence_level: EvidenceLevel::Source,
                reason: format!("user-agent comparison failed: {error}"),
            });
            return;
        }
    };

    if comparisons.is_empty() {
        checks.push(CheckStatus::Skipped {
            rule_id,
            evidence_level: EvidenceLevel::Source,
            reason: "no user-agent comparison profiles were captured".to_owned(),
        });
        return;
    }

    let divergent: Vec<&crate::domain::UserAgentComparison> = comparisons
        .iter()
        .filter(|c| c.cloaking_suspected)
        .collect();
    if divergent.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id,
            evidence_level: EvidenceLevel::Source,
        });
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
    checks.push(CheckStatus::Failed {
        rule_id,
        evidence_level: EvidenceLevel::Source,
    });
}

/// Passively matches bounded inline-injection and redirect indicators (ADR 0035).
///
/// Reports matched indicator names and confidence only; never emits compromise,
/// phishing, or malicious verdicts.
pub(super) fn check_site_integrity_inline_indicators(
    http: &HttpEvidence,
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

    let indicators = collect_inline_integrity_indicators(http);
    if indicators.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id,
            evidence_level: EvidenceLevel::Source,
        });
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
    checks.push(CheckStatus::Failed {
        rule_id,
        evidence_level: EvidenceLevel::Source,
    });
}

/// Collects passive site-integrity indicator labels from `http.body_text`.
pub(super) fn collect_inline_integrity_indicators(http: &HttpEvidence) -> Vec<&'static str> {
    let lower = http.body_text.to_ascii_lowercase();
    let mut indicators = Vec::new();

    if lower.contains("eval(atob(")
        || lower.contains("function(atob(")
        || lower.contains("eval(unescape(")
        || lower.contains("document.write(unescape(")
    {
        indicators.push("obfuscated_inline_eval_decode");
    }

    let doc = scraper::Html::parse_document(&http.body_text);
    if let Ok(iframe_sel) = scraper::Selector::parse("iframe") {
        let has_hidden_iframe = doc.select(&iframe_sel).any(|el| {
            let style = el
                .value()
                .attr("style")
                .unwrap_or_default()
                .to_ascii_lowercase()
                .replace(' ', "");
            let width = el.value().attr("width").unwrap_or_default().trim();
            let height = el.value().attr("height").unwrap_or_default().trim();
            style.contains("display:none")
                || style.contains("visibility:hidden")
                || style.contains("opacity:0")
                || width == "0"
                || height == "0"
        });
        if has_hidden_iframe {
            indicators.push("hidden_or_zero_size_iframe");
        }
    }

    let origin_host = url::Url::parse(&http.final_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
    if let Ok(meta_sel) = scraper::Selector::parse("meta[http-equiv]") {
        let has_cross_origin_refresh = doc.select(&meta_sel).any(|el| {
            let equiv = el.value().attr("http-equiv").unwrap_or_default();
            if !equiv.eq_ignore_ascii_case("refresh") {
                return false;
            }
            let content = el.value().attr("content").unwrap_or_default();
            extract_meta_refresh_url(content)
                .and_then(|u| url::Url::parse(&u).ok())
                .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                .is_some_and(|host| origin_host.as_deref() != Some(host.as_str()))
        });
        if has_cross_origin_refresh {
            indicators.push("cross_origin_meta_refresh");
        }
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
