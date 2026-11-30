//! Deployment leak checks: local hosts, source maps.

use crate::analysis::document::DocumentObservations;
use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};

use super::{RULE_LOCALHOST_LEAK, RULE_SOURCE_MAP_EXPOSURE};

pub(super) fn is_local_or_dev_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "localhost"
        || h == "127.0.0.1"
        || h == "0.0.0.0"
        || h == "::1"
        || h == "[::1]"
        || h.rsplit_once('.')
            .is_some_and(|(_, tld)| tld == "local" || tld == "localhost")
}

pub(super) fn check_localhost_leaks(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let page_host = url::Url::parse(&http.final_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned));
    if page_host.as_deref().is_some_and(is_local_or_dev_host) {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_LOCALHOST_LEAK),
            evidence_level: EvidenceLevel::Source,
            reason: "target host itself is a local or development host".to_owned(),
        });
        return;
    }

    let mut leaks = Vec::new();
    let mut inspect = |kind: &str, raw: &str| {
        if leaks.len() >= 10 {
            return;
        }
        if let Ok(parsed) = url::Url::parse(raw.trim())
            && let Some(host) = parsed.host_str()
            && is_local_or_dev_host(host)
        {
            leaks.push(format!("{kind}: {}", parsed.as_str()));
        }
    };

    for script in &obs.scripts {
        if let Some(src) = &script.src {
            inspect("script", src);
        }
    }
    for sheet in &obs.stylesheets {
        inspect("stylesheet", &sheet.href);
    }
    for img in &obs.images {
        if let Some(src) = &img.src {
            inspect("image", src);
        }
    }
    for form in &obs.forms {
        if let Some(action) = &form.action {
            inspect("form", action);
        }
    }
    for link in &obs.links {
        inspect("link", &link.href);
    }

    if leaks.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_LOCALHOST_LEAK),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_LOCALHOST_LEAK),
            evidence_level: EvidenceLevel::Source,
        });
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_LOCALHOST_LEAK),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!(
                "Local/development URLs leaked into public HTML ({})",
                leaks.len()
            ),
            summary: format!(
                "Public page `{}` references {} local/development endpoint(s) (for example `{}`), indicating a misconfigured build or deployment base URL.",
                http.final_url,
                leaks.len(),
                leaks[0]
            ),
            evidence_refs: leaks
                .iter()
                .take(4)
                .map(|entry| EvidenceRef::new(EvidenceSource::HttpBody, entry.clone()))
                .collect(),
            remediation: Some(
                "Replace `localhost`, `127.0.0.1`, and `.local` URLs with production origins or relative paths in build-time environment variables."
                    .to_owned(),
            ),
        });
    }
}

pub(super) fn check_source_map_exposure(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut matches = Vec::new();
    for line in http.body_text.lines() {
        if let Some(idx) = line.find("sourceMappingURL=") {
            let url_part = line[idx + "sourceMappingURL=".len()..]
                .trim()
                .trim_end_matches("*/")
                .trim();
            if !url_part.is_empty() && !url_part.starts_with("data:") {
                matches.push(url_part.to_owned());
                if matches.len() >= 4 {
                    break;
                }
            }
        }
    }

    if matches.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_SOURCE_MAP_EXPOSURE),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_SOURCE_MAP_EXPOSURE),
            evidence_level: EvidenceLevel::Source,
        });
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SOURCE_MAP_EXPOSURE),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Public source map reference(s) exposed ({})", matches.len()),
            summary: format!(
                "Captured response references external source map `{}` via `sourceMappingURL`, which can expose unminified source code.",
                matches[0]
            ),
            evidence_refs: matches
                .iter()
                .map(|m| EvidenceRef::new(EvidenceSource::HttpBody, format!("sourceMappingURL={m}")))
                .collect(),
            remediation: Some(
                "Restrict `.map` files to private error-tracking uploads or strip `sourceMappingURL` comments from public builds."
                    .to_owned(),
            ),
        });
    }
}
