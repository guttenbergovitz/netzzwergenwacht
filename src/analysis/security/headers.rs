//! Response-header checks: HSTS, framing, referrer, CORS, isolation and disclosure.

use crate::analysis::document::DocumentObservations;
use crate::analysis::header_value;
use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};

use super::dom::redacted_url;
use super::{
    RULE_CORS, RULE_CROSS_ORIGIN_ISOLATION, RULE_DEBUG_HEADERS, RULE_HSTS, RULE_HSTS_DURATION,
    RULE_HSTS_PRELOAD, RULE_PERMISSIONS_POLICY, RULE_REFERRER, RULE_SENSITIVE_CACHE,
    RULE_VERSION_DISCLOSURE, RULE_XCTO, RULE_XFO, VALID_REFERRER_POLICIES,
};

pub(super) fn check_hsts(
    http: &HttpEvidence,
    uses_https: bool,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if !uses_https {
        checks.push(CheckStatus::skipped(
            RULE_HSTS,
            EvidenceLevel::Source,
            "HSTS only applies to HTTPS responses".to_owned(),
        ));
        return;
    }

    match header_value(http, "strict-transport-security").map(str::trim) {
        Some(val) if parse_hsts_max_age(val).is_some_and(|age| age > 0) => {
            checks.push(CheckStatus::passed(RULE_HSTS, EvidenceLevel::Source));
        }
        Some(val) => {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_HSTS),
                category: FindingCategory::Security,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Medium,
                confidence: Confidence::High,
                title: "Invalid or disabled Strict-Transport-Security (HSTS) header".to_owned(),
                summary: format!("HSTS header `{val}` lacks a positive `max-age` directive (> 0)."),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::HttpHeaders,
                    format!("strict-transport-security={val}"),
                )],
                remediation: Some(
                    "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(RULE_HSTS, EvidenceLevel::Source));
        }
        None => {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_HSTS),
                category: FindingCategory::Security,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Medium,
                confidence: Confidence::High,
                title: "Missing Strict-Transport-Security (HSTS) header".to_owned(),
                summary: format!(
                    "HTTPS response from {} omitted `strict-transport-security`.",
                    redacted_url(&http.final_url)
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::HttpHeaders,
                    "strict-transport-security=absent",
                )],
                remediation: Some(
                    "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(RULE_HSTS, EvidenceLevel::Source));
        }
    }
}

pub(super) fn parse_hsts_max_age(value: &str) -> Option<u64> {
    for part in value.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("max-age")
        {
            return v.trim().trim_matches('"').parse::<u64>().ok();
        }
    }
    None
}

pub(super) fn check_xcto(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    match header_value(http, "x-content-type-options") {
        Some(val) if val.trim().eq_ignore_ascii_case("nosniff") => {
            checks.push(CheckStatus::passed(RULE_XCTO, EvidenceLevel::Source));
        }
        other => {
            let detail = other.map_or_else(|| "absent".to_owned(), |v| format!("value={v}"));
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_XCTO),
                category: FindingCategory::Security,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Low,
                confidence: Confidence::High,
                title: "Missing or invalid X-Content-Type-Options header".to_owned(),
                summary: format!("Expected `x-content-type-options: nosniff`, observed {detail}."),
                evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpHeaders, detail)],
                remediation: Some("Set `X-Content-Type-Options: nosniff`.".to_owned()),
            });
            checks.push(CheckStatus::failed(RULE_XCTO, EvidenceLevel::Source));
        }
    }
}

pub(super) fn check_xfo(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let has_frame_ancestors = header_value(http, "content-security-policy")
        .is_some_and(|csp| csp.to_ascii_lowercase().contains("frame-ancestors"));
    let valid_xfo = header_value(http, "x-frame-options").is_some_and(|v| {
        let upper = v.trim().to_ascii_uppercase();
        upper == "DENY" || upper == "SAMEORIGIN"
    });

    if valid_xfo || has_frame_ancestors {
        checks.push(CheckStatus::passed(RULE_XFO, EvidenceLevel::Source));
    } else {
        let observed = header_value(http, "x-frame-options").map_or_else(
            || "x-frame-options=absent".to_owned(),
            |v| format!("x-frame-options={v}"),
        );
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_XFO),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "Missing or invalid clickjacking protection".to_owned(),
            summary: format!(
                "Expected `X-Frame-Options: DENY|SAMEORIGIN` or CSP `frame-ancestors`; observed {observed}."
            ),
            evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpHeaders, observed)],
            remediation: Some(
                "Set `X-Frame-Options: DENY` (or `SAMEORIGIN`) and CSP `frame-ancestors`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_XFO, EvidenceLevel::Source));
    }
}

pub(super) fn check_referrer_policy(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    match header_value(http, "referrer-policy").map(str::trim) {
        Some(val) if !val.is_empty() => {
            let lower = val.to_ascii_lowercase();
            let last_token = lower.split(',').next_back().map_or("", str::trim);
            if last_token == "unsafe-url" || !VALID_REFERRER_POLICIES.contains(&last_token) {
                findings.push(Finding {
                    fingerprint: FindingFingerprint::default(),
                    rule_id: RuleId::new(RULE_REFERRER),
                    category: FindingCategory::Security,
                    evidence_level: EvidenceLevel::Source,
                    kind: FindingKind::Deterministic,
                    severity: Severity::Low,
                    confidence: Confidence::High,
                    title: "Weak or unrecognised Referrer-Policy header".to_owned(),
                    summary: format!(
                        "Referrer-Policy `{val}` is weak (`unsafe-url`) or non-standard."
                    ),
                    evidence_refs: vec![EvidenceRef::new(
                        EvidenceSource::HttpHeaders,
                        format!("referrer-policy={val}"),
                    )],
                    remediation: Some(
                        "Set `Referrer-Policy: strict-origin-when-cross-origin` or stricter."
                            .to_owned(),
                    ),
                });
                checks.push(CheckStatus::failed(RULE_REFERRER, EvidenceLevel::Source));
            } else {
                checks.push(CheckStatus::passed(RULE_REFERRER, EvidenceLevel::Source));
            }
        }
        _ => {
            findings.push(Finding {
                fingerprint: FindingFingerprint::default(),
                rule_id: RuleId::new(RULE_REFERRER),
                category: FindingCategory::Security,
                evidence_level: EvidenceLevel::Source,
                kind: FindingKind::Deterministic,
                severity: Severity::Info,
                confidence: Confidence::High,
                title: "Missing Referrer-Policy header".to_owned(),
                summary: format!(
                    "Response from {} did not include `referrer-policy`.",
                    redacted_url(&http.final_url)
                ),
                evidence_refs: vec![EvidenceRef::new(
                    EvidenceSource::HttpHeaders,
                    "referrer-policy=absent",
                )],
                remediation: Some(
                    "Set `Referrer-Policy: strict-origin-when-cross-origin` or stricter."
                        .to_owned(),
                ),
            });
            checks.push(CheckStatus::failed(RULE_REFERRER, EvidenceLevel::Source));
        }
    }
}

pub(super) fn check_cors(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(acao) = http.first_header_value("access-control-allow-origin") else {
        checks.push(CheckStatus::skipped(
            RULE_CORS,
            EvidenceLevel::Source,
            "no Access-Control-Allow-Origin header observed".to_owned(),
        ));
        return;
    };

    let trimmed = acao.trim();
    let allow_creds = http
        .first_header_value("access-control-allow-credentials")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

    if trimmed == "*" && allow_creds {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CORS),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Invalid wildcard CORS with Allow-Credentials".to_owned(),
            summary:
                "`Access-Control-Allow-Origin: *` is paired with `Access-Control-Allow-Credentials: true`; browsers reject credentialed responses with wildcard origins."
                    .to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                "acao=*;acac=true",
            )],
            remediation: Some(
                "Restrict `Access-Control-Allow-Origin` to explicit trusted origins when credentials are allowed."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_CORS, EvidenceLevel::Source));
    } else if trimmed == "*" {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CORS),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: "Wildcard CORS policy (`*`)".to_owned(),
            summary: "`Access-Control-Allow-Origin: *` permits cross-origin reads from any origin."
                .to_owned(),
            evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpHeaders, "acao=*")],
            remediation: Some(
                "Verify wildcard CORS is intentional for public non-sensitive content.".to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(RULE_CORS, EvidenceLevel::Source));
    } else {
        checks.push(CheckStatus::passed(RULE_CORS, EvidenceLevel::Source));
    }
}

pub(super) fn check_permissions_policy(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if header_value(http, "permissions-policy").is_some_and(|v| !v.trim().is_empty()) {
        checks.push(CheckStatus::passed(
            RULE_PERMISSIONS_POLICY,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_PERMISSIONS_POLICY),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Info,
            confidence: Confidence::High,
            title: "Missing Permissions-Policy header".to_owned(),
            summary: format!(
                "Response from {} did not include a `Permissions-Policy` header.",
                redacted_url(&http.final_url)
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                "permissions-policy=absent",
            )],
            remediation: Some(
                "Add `Permissions-Policy` to restrict unused browser APIs (camera, microphone, geolocation)."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_PERMISSIONS_POLICY,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_version_disclosure(
    http: &HttpEvidence,
    obs: Option<&DocumentObservations>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let has_version = |val: &str| {
        val.contains('/')
            && val
                .split('/')
                .nth(1)
                .is_some_and(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
    };

    let mut exposed = Vec::new();
    for hdr in ["server", "x-powered-by", "x-aspnet-version"] {
        if let Some(val) = header_value(http, hdr)
            && has_version(val)
        {
            exposed.push(format!("{hdr}: {val}"));
        }
    }
    if let Some(gen_meta) = obs.and_then(|o| o.meta_generator.as_deref())
        && gen_meta.chars().any(|c| c.is_ascii_digit())
    {
        exposed.push(format!("meta[name=generator]: {gen_meta}"));
    }

    if exposed.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_VERSION_DISCLOSURE,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_VERSION_DISCLOSURE),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "Software version disclosure in headers or generator meta".to_owned(),
            summary: format!("Exposed version indicators: {}.", exposed.join("; ")),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("version_disclosures={}", exposed.len()),
            )],
            remediation: Some(
                "Strip version numbers from `Server`/`X-Powered-By` headers and `<meta name=\"generator\">`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_VERSION_DISCLOSURE,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_cross_origin_isolation(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let opener_policy = header_value(http, "cross-origin-opener-policy");
    let resource_policy = header_value(http, "cross-origin-resource-policy");
    if opener_policy.is_some() && resource_policy.is_some() {
        checks.push(CheckStatus::passed(
            RULE_CROSS_ORIGIN_ISOLATION,
            EvidenceLevel::Source,
        ));
    } else {
        let mut missing = Vec::new();
        if opener_policy.is_none() {
            missing.push("Cross-Origin-Opener-Policy");
        }
        if resource_policy.is_none() {
            missing.push("Cross-Origin-Resource-Policy");
        }
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CROSS_ORIGIN_ISOLATION),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Info,
            confidence: Confidence::High,
            title: "Missing cross-origin isolation headers".to_owned(),
            summary: format!("Response omits {}.", missing.join(" and ")),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("missing={}", missing.join(",")),
            )],
            remediation: Some(
                "Set `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` where compatible."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_CROSS_ORIGIN_ISOLATION,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_sensitive_cache(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let has_password = obs.forms.iter().any(|f| f.has_password_input);
    if !has_password {
        checks.push(CheckStatus::skipped(
            RULE_SENSITIVE_CACHE,
            EvidenceLevel::Source,
            "no password form present".to_owned(),
        ));
        return;
    }

    let cc = header_value(http, "cache-control").map_or_default(str::to_ascii_lowercase);
    if cc.contains("no-store") {
        checks.push(CheckStatus::passed(
            RULE_SENSITIVE_CACHE,
            EvidenceLevel::Source,
        ));
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SENSITIVE_CACHE),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Page with password form lacks Cache-Control: no-store".to_owned(),
            summary: format!(
                "Response containing a password input returned `Cache-Control: {}` without `no-store`.",
                if cc.is_empty() { "<missing>" } else { &cc }
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("has_password_form=true;cache_control={cc}"),
            )],
            remediation: Some(
                "Send `Cache-Control: no-store` on authentication and sensitive form responses."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_SENSITIVE_CACHE,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_hsts_preload(
    http: &HttpEvidence,
    uses_https: bool,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const PRELOAD_MIN_MAX_AGE_SECS: u64 = 31_536_000; // 1 year
    if !uses_https {
        checks.push(CheckStatus::skipped(
            RULE_HSTS_PRELOAD,
            EvidenceLevel::Source,
            "target did not use HTTPS".to_owned(),
        ));
        return;
    }
    let Some(hsts) = header_value(http, "strict-transport-security") else {
        checks.push(CheckStatus::skipped(
            RULE_HSTS_PRELOAD,
            EvidenceLevel::Source,
            "Strict-Transport-Security header absent".to_owned(),
        ));
        return;
    };
    let lower = hsts.to_ascii_lowercase();
    let directives: Vec<&str> = lower.split(';').map(str::trim).collect();
    let max_age = directives.iter().find_map(|part| {
        part.strip_prefix("max-age=")
            .and_then(|v| v.trim().parse::<u64>().ok())
    });
    let mut missing = Vec::new();
    if max_age.is_none_or(|age| age < PRELOAD_MIN_MAX_AGE_SECS) {
        missing.push("max-age>=31536000");
    }
    if !directives.contains(&"includesubdomains") {
        missing.push("includeSubDomains");
    }
    if !directives.contains(&"preload") {
        missing.push("preload");
    }
    if missing.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_HSTS_PRELOAD,
            EvidenceLevel::Source,
        ));
    } else {
        let joined = missing.join(", ");
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_HSTS_PRELOAD),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Info,
            confidence: Confidence::High,
            title: "HSTS header is not eligible for preload".to_owned(),
            summary: format!(
                "Strict-Transport-Security is present but lacks preload directive requirement(s): {joined}."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("hsts_preload_missing={joined}"),
            )],
            remediation: Some(
                "Add `max-age=31536000; includeSubDomains; preload` only after confirming every subdomain serves HTTPS."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_HSTS_PRELOAD,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_hsts_duration(
    http: &HttpEvidence,
    uses_https: bool,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const MIN_RECOMMENDED_HSTS_SECS: u64 = 15_552_000; // 180 days
    if !uses_https {
        checks.push(CheckStatus::skipped(
            RULE_HSTS_DURATION,
            EvidenceLevel::Source,
            "target did not use HTTPS".to_owned(),
        ));
        return;
    }
    let Some(hsts) = header_value(http, "strict-transport-security") else {
        checks.push(CheckStatus::skipped(
            RULE_HSTS_DURATION,
            EvidenceLevel::Source,
            "Strict-Transport-Security header absent".to_owned(),
        ));
        return;
    };
    let max_age = hsts.split(';').map(str::trim).find_map(|part| {
        part.to_ascii_lowercase()
            .strip_prefix("max-age=")
            .and_then(|v| v.trim().parse::<u64>().ok())
    });

    if let Some(secs) = max_age
        && secs > 0
        && secs < MIN_RECOMMENDED_HSTS_SECS
    {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_HSTS_DURATION),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Short HSTS max-age ({secs}s < 180 days)"),
            summary: format!(
                "Strict-Transport-Security `max-age={secs}` is shorter than the recommended 180-day (15,552,000s) minimum."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("hsts_max_age={secs}"),
            )],
            remediation: Some(
                "Increase HSTS `max-age` to at least `15552000` (180 days) or `31536000` (1 year)."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::failed(
            RULE_HSTS_DURATION,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::passed(
            RULE_HSTS_DURATION,
            EvidenceLevel::Source,
        ));
    }
}

pub(super) fn check_debug_headers(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const DEBUG_HEADER_NAMES: &[&str] = &[
        "x-debug-token",
        "x-debug-token-link",
        "x-symfony-profiler",
        "x-aspnet-version",
        "x-aspnetmvc-version",
    ];
    let exposed: Vec<String> = http
        .headers
        .iter()
        .filter(|h| {
            let lower = h.name.to_ascii_lowercase();
            DEBUG_HEADER_NAMES.contains(&lower.as_str())
        })
        .map(|h| format!("{}: {}", h.name, h.value))
        .collect();

    if exposed.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_DEBUG_HEADERS,
            EvidenceLevel::Source,
        ));
    } else {
        checks.push(CheckStatus::failed(
            RULE_DEBUG_HEADERS,
            EvidenceLevel::Source,
        ));
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_DEBUG_HEADERS),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: format!("Debug/profiler response headers exposed ({})", exposed.len()),
            summary: format!(
                "HTTP response exposes framework profiler or debug header(s) (for example `{}`).",
                exposed[0]
            ),
            evidence_refs: exposed
                .iter()
                .take(4)
                .map(|entry| EvidenceRef::new(EvidenceSource::HttpHeaders, entry.clone()))
                .collect(),
            remediation: Some(
                "Disable development profilers and strip debug headers (`X-Debug-Token*`, `X-AspNet-Version`) in production."
                    .to_owned(),
            ),
        });
    }
}
