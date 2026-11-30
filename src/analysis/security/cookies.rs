//! Cookie attribute, prefix, lifetime and identifier checks.

use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};

use super::{
    RULE_COOKIE_INCONSISTENT_ATTRS, RULE_COOKIE_INSECURE_SAMESITE, RULE_COOKIE_INVALID_DOMAIN,
    RULE_COOKIE_LIFETIME, RULE_COOKIE_PREFIX, RULE_COOKIES, RULE_PERSISTENT_IDENTIFIERS,
    RULE_SESSION_COOKIE_HTTPONLY,
};

pub(super) fn check_cookies(
    http: &HttpEvidence,
    uses_https: bool,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let cookies = http.header_values("set-cookie");
    if cookies.is_empty() {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_COOKIES),
            evidence_level: EvidenceLevel::Source,
            reason: "no Set-Cookie headers observed".to_owned(),
        });
        return;
    }

    let mut missing_secure = 0usize;
    let mut missing_httponly_session = 0usize;
    let mut missing_samesite = 0usize;

    for raw in &cookies {
        let lower = raw.to_ascii_lowercase();
        let mut parts = lower.split(';');
        let name_part = parts
            .next()
            .unwrap_or("")
            .split('=')
            .next()
            .unwrap_or("")
            .trim();
        let looks_sensitive = [
            "sess",
            "sid",
            "token",
            "auth",
            "jwt",
            "csrf",
            "xsrf",
            "__host-",
            "__secure-",
        ]
        .iter()
        .any(|kw| name_part.contains(kw));
        let attrs: Vec<&str> = parts.map(str::trim).collect();
        if uses_https && !attrs.contains(&"secure") {
            missing_secure += 1;
        }
        if looks_sensitive && !attrs.contains(&"httponly") {
            missing_httponly_session += 1;
        }
        if !attrs.iter().any(|a| a.starts_with("samesite=")) {
            missing_samesite += 1;
        }
    }

    if missing_secure == 0 && missing_httponly_session == 0 && missing_samesite == 0 {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_COOKIES),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        let severity = if missing_secure > 0 || missing_httponly_session > 0 {
            Severity::Medium
        } else {
            Severity::Low
        };
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_COOKIES),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity,
            confidence: Confidence::High,
            title: "Cookies missing security hardening attributes".to_owned(),
            summary: format!(
                "Across {} Set-Cookie header(s): {missing_secure} missing `Secure`, {missing_httponly_session} session/auth cookie(s) missing `HttpOnly`, {missing_samesite} missing `SameSite`.",
                cookies.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("set_cookie_count={}", cookies.len()),
            )],
            remediation: Some(
                "Set `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`) on session/sensitive cookies."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_COOKIES),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_cookie_attributes(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const MAX_COOKIE_AGE_SECS: u64 = 34_560_000; // 400 days (RFC 6265bis)
    const TRACKING_LIFETIME_SECS: u64 = 2_592_000; // 30 days
    let cookies = http.header_values("set-cookie");
    if cookies.is_empty() {
        for rule in [
            RULE_COOKIE_PREFIX,
            RULE_COOKIE_LIFETIME,
            RULE_COOKIE_INVALID_DOMAIN,
            RULE_COOKIE_INSECURE_SAMESITE,
            RULE_COOKIE_INCONSISTENT_ATTRS,
            RULE_PERSISTENT_IDENTIFIERS,
        ] {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId::new((*rule).to_owned()),
                evidence_level: EvidenceLevel::Source,
                reason: "no Set-Cookie headers present".to_owned(),
            });
        }
        return;
    }

    let page_host = url::Url::parse(&http.final_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));

    let mut prefix_violations = Vec::new();
    let mut excessive_lifetimes = Vec::new();
    let mut invalid_domains = Vec::new();
    let mut insecure_samesite_none = Vec::new();
    let mut inconsistent_attrs = Vec::new();
    let mut persistent_identifiers = Vec::new();

    for raw in &cookies {
        let mut parts = raw.split(';').map(str::trim);
        let Some(name_val) = parts.next() else {
            continue;
        };
        let cookie_name = name_val.split('=').next().unwrap_or("").trim();
        let attrs: Vec<String> = parts.map(str::to_ascii_lowercase).collect();

        let has_secure = attrs.iter().any(|a| a == "secure");
        let has_domain = attrs.iter().any(|a| a.starts_with("domain="));
        let has_root_path = attrs.iter().any(|a| a == "path=/");

        let domain_val = attrs
            .iter()
            .find_map(|a| a.strip_prefix("domain="))
            .map(str::trim);

        let samesite_val = attrs
            .iter()
            .find_map(|a| a.strip_prefix("samesite="))
            .map(str::trim);

        let max_age = attrs
            .iter()
            .find_map(|a| a.strip_prefix("max-age="))
            .and_then(|s| s.trim().parse::<u64>().ok());

        // Existing checks
        if (cookie_name.starts_with("__Host-") && (!has_secure || has_domain || !has_root_path))
            || (cookie_name.starts_with("__Secure-") && !has_secure)
        {
            prefix_violations.push(cookie_name.to_owned());
        }

        if let Some(secs) = max_age.filter(|&secs| secs > MAX_COOKIE_AGE_SECS) {
            excessive_lifetimes.push(format!("{cookie_name} ({secs}s)"));
        }

        if let (Some(domain), Some(host)) = (domain_val, &page_host) {
            let domain = domain.trim_start_matches('.');
            if !host.ends_with(domain) && domain != host {
                invalid_domains.push(format!("{cookie_name} (domain={domain})"));
            }
        }

        // New: insecure SameSite=None
        if samesite_val == Some("none") && !has_secure {
            insecure_samesite_none.push(cookie_name.to_owned());
        }

        // New: inconsistent attributes (SameSite=Strict without Secure is weak)
        if samesite_val == Some("strict") && !has_secure {
            inconsistent_attrs.push(format!("{cookie_name} (SameSite=Strict without Secure)"));
        }

        // New: persistent tracking identifiers
        let is_tracking_name = cookie_name.to_ascii_lowercase().contains("_ga")
            || cookie_name.to_ascii_lowercase().contains("_gid")
            || cookie_name.to_ascii_lowercase().contains("_fbp")
            || cookie_name.to_ascii_lowercase().starts_with("_pk")
            || cookie_name.to_ascii_lowercase().starts_with("__utm");

        if let Some(secs) =
            max_age.filter(|&secs| is_tracking_name && secs > TRACKING_LIFETIME_SECS)
        {
            let rounded_days = secs / 86_400
                + u64::from(
                    secs % 86_400 > 43_200 || (secs % 86_400 == 43_200 && (secs / 86_400) % 2 == 1),
                );
            persistent_identifiers.push(format!("{cookie_name} ({rounded_days}d)"));
        }
    }

    emit_prefix_violations(&prefix_violations, findings, checks);
    emit_excessive_lifetimes(&excessive_lifetimes, findings, checks);
    emit_invalid_domains(&invalid_domains, findings, checks);
    emit_insecure_samesite_none(&insecure_samesite_none, findings, checks);
    emit_inconsistent_attrs(&inconsistent_attrs, findings, checks);
    emit_persistent_identifiers(&persistent_identifiers, findings, checks);
}

pub(super) fn emit_prefix_violations(
    prefix_violations: &[String],
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if prefix_violations.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_COOKIE_PREFIX),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_COOKIE_PREFIX),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!("Cookie prefix contract violated ({})", prefix_violations.len()),
            summary: format!(
                "Cookies using `__Host-` or `__Secure-` prefix violate required attributes: {}.",
                prefix_violations.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("prefix_violations={}", prefix_violations.join(",")),
            )],
            remediation: Some(
                "Ensure `__Secure-` cookies set `Secure` and `__Host-` cookies set `Secure; Path=/` without `Domain`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_COOKIE_PREFIX),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn emit_excessive_lifetimes(
    excessive_lifetimes: &[String],
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if excessive_lifetimes.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_COOKIE_LIFETIME),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_COOKIE_LIFETIME),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!(
                "Cookies exceed 400-day Max-Age cap ({})",
                excessive_lifetimes.len()
            ),
            summary: format!(
                "Set-Cookie declares Max-Age > 400 days: {}.",
                excessive_lifetimes.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("excessive_cookie_lifetimes={}", excessive_lifetimes.len()),
            )],
            remediation: Some("Cap cookie lifetimes to 400 days (34,560,000s) or less.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_COOKIE_LIFETIME),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn emit_invalid_domains(
    invalid_domains: &[String],
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if invalid_domains.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_COOKIE_INVALID_DOMAIN),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_COOKIE_INVALID_DOMAIN),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!(
                "Cookies with invalid domain scope ({})",
                invalid_domains.len()
            ),
            summary: format!(
                "Set-Cookie declares Domain attribute not matching page host: {}.",
                invalid_domains.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("invalid_domain_scopes={}", invalid_domains.len()),
            )],
            remediation: Some(
                "Ensure cookie Domain attribute matches or is a parent of page host.".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_COOKIE_INVALID_DOMAIN),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn emit_insecure_samesite_none(
    insecure_samesite_none: &[String],
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if insecure_samesite_none.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_COOKIE_INSECURE_SAMESITE),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_COOKIE_INSECURE_SAMESITE),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!(
                "SameSite=None cookies without Secure ({})",
                insecure_samesite_none.len()
            ),
            summary: format!(
                "Cookies with SameSite=None must set Secure attribute: {}.",
                insecure_samesite_none.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!(
                    "insecure_samesite_none={}",
                    insecure_samesite_none.join(",")
                ),
            )],
            remediation: Some("Add Secure attribute to all SameSite=None cookies.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_COOKIE_INSECURE_SAMESITE),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn emit_inconsistent_attrs(
    inconsistent_attrs: &[String],
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if inconsistent_attrs.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_COOKIE_INCONSISTENT_ATTRS),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_COOKIE_INCONSISTENT_ATTRS),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!(
                "Cookies with inconsistent attributes ({})",
                inconsistent_attrs.len()
            ),
            summary: format!(
                "Cookies declare contradictory attributes: {}.",
                inconsistent_attrs.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("inconsistent_attrs={}", inconsistent_attrs.len()),
            )],
            remediation: Some(
                "Add Secure to SameSite=Strict cookies for consistent security.".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_COOKIE_INCONSISTENT_ATTRS),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn emit_persistent_identifiers(
    persistent_identifiers: &[String],
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if persistent_identifiers.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_PERSISTENT_IDENTIFIERS),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_PERSISTENT_IDENTIFIERS),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!(
                "Persistent tracking identifiers detected ({})",
                persistent_identifiers.len()
            ),
            summary: format!(
                "Cookies with tracking name patterns and long lifetimes (>30d): {}.",
                persistent_identifiers.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("persistent_trackers={}", persistent_identifiers.len()),
            )],
            remediation: Some(
                "Reduce tracking cookie lifetimes or disclose tracking practices.".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_PERSISTENT_IDENTIFIERS),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_session_cookie_httponly(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let cookies = http.header_values("set-cookie");
    if cookies.is_empty() {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_SESSION_COOKIE_HTTPONLY),
            evidence_level: EvidenceLevel::Source,
            reason: "no Set-Cookie headers present".to_owned(),
        });
        return;
    }

    let missing: Vec<String> = cookies
        .iter()
        .filter_map(|raw| {
            let name = raw.split(';').next()?.split('=').next()?.trim();
            let low_name = name.to_ascii_lowercase();
            let looks_session = [
                "session",
                "sess",
                "sid",
                "jsessionid",
                "phpsessid",
                "auth",
                "token",
                "jwt",
            ]
            .iter()
            .any(|kw| low_name.contains(kw));
            let has_httponly = raw
                .split(';')
                .skip(1)
                .any(|attr| attr.trim().eq_ignore_ascii_case("httponly"));
            (looks_session && !has_httponly).then(|| name.to_owned())
        })
        .collect();

    if missing.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_SESSION_COOKIE_HTTPONLY),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SESSION_COOKIE_HTTPONLY),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!("Session-like cookies missing HttpOnly ({})", missing.len()),
            summary: format!(
                "Set-Cookie for session/auth cookie(s) omits `HttpOnly`: {}.",
                missing.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("session_cookies_missing_httponly={}", missing.join(",")),
            )],
            remediation: Some(
                "Add `HttpOnly` to all session and authentication cookies to mitigate XSS theft."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_SESSION_COOKIE_HTTPONLY),
            evidence_level: EvidenceLevel::Source,
        });
    }
}
