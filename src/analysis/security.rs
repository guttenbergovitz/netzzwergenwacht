//! `SicherheitsZwerg` — passive HTTP transport and security-header checks.
//!
//! Validates both presence and basic semantic validity of security headers.

mod cookies;
mod csp;
mod deploy;
mod dom;
mod headers;
mod integrity;
mod privacy;
mod tls;

use crate::adapters::testssl::TestsslEvidence;
use crate::analysis::document::DocumentObservations;
use crate::analysis::{require_http, skip_all};
use crate::brigade::DwarfId;
use crate::domain::{
    AnalyserResult, CheckStatus, CollectorOutcome, Confidence, EvidenceLevel, EvidenceRef,
    EvidenceSnapshot, EvidenceSource, Finding, FindingCategory, FindingFingerprint, FindingKind,
    RuleId, Severity,
};

use self::cookies::{check_cookie_attributes, check_cookies, check_session_cookie_httponly};
use self::csp::{check_csp, check_csp_directives, check_csp_form_action};
use self::deploy::{check_localhost_leaks, check_source_map_exposure};
use self::dom::{
    check_cross_origin_forms, check_exposed_secrets, check_iframe_sandbox, check_insecure_forms,
    check_mixed_content, check_sensitive_get_forms, check_sensitive_url_params, check_sri,
    check_stack_trace_leak,
};
use self::headers::{
    check_cors, check_cross_origin_isolation, check_debug_headers, check_hsts, check_hsts_duration,
    check_hsts_preload, check_permissions_policy, check_referrer_policy, check_sensitive_cache,
    check_version_disclosure, check_xcto, check_xfo,
};
use self::integrity::{check_site_integrity_inline_indicators, check_site_integrity_ua_divergence};
use self::privacy::{check_analytics_consent_wiring, check_privacy_browser_signals};
use self::tls::{check_https, check_tls_expiry, check_tls_verification};

const RULE_HTTPS: &str = "sec.transport.https";

const RULE_TLS_EXPIRY: &str = "sec.tls.certificate_expiry";

const RULE_TLS_VERIFICATION: &str = "sec.tls.certificate_verification";

const RULE_HSTS: &str = "sec.headers.hsts";

const RULE_CSP: &str = "sec.headers.csp";

const RULE_XCTO: &str = "sec.headers.x_content_type_options";

const RULE_XFO: &str = "sec.headers.x_frame_options";

const RULE_REFERRER: &str = "sec.headers.referrer_policy";

const RULE_COOKIES: &str = "sec.headers.cookies";

const RULE_CORS: &str = "sec.headers.cors";

const RULE_MIXED_CONTENT: &str = "sec.dom.mixed_content";

const RULE_SRI: &str = "sec.dom.subresource_integrity";

const RULE_PERMISSIONS_POLICY: &str = "sec.headers.permissions_policy";

const RULE_VERSION_DISCLOSURE: &str = "sec.headers.version_disclosure";

const RULE_INSECURE_FORMS: &str = "sec.dom.insecure_forms";

const RULE_EXPOSED_SECRETS: &str = "sec.dom.exposed_secrets";

const RULE_CROSS_ORIGIN_ISOLATION: &str = "sec.headers.cross_origin_isolation";

const RULE_SENSITIVE_CACHE: &str = "sec.headers.sensitive_cache";

const RULE_IFRAME_SANDBOX: &str = "sec.dom.iframe_sandbox";

const RULE_CSP_OBJECT: &str = "sec.csp.missing_object_restriction";

const RULE_CSP_BASE_URI: &str = "sec.csp.missing_base_uri_restriction";

const RULE_CSP_REPORT_ONLY: &str = "sec.csp.report_only_without_enforcement";

const RULE_CSP_UNSAFE_EVAL: &str = "sec.csp.unsafe_eval";

const RULE_COOKIE_PREFIX: &str = "sec.cookies.prefix_violation";

const RULE_COOKIE_LIFETIME: &str = "sec.cookies.excessive_lifetime";

const RULE_FORM_CROSS_ORIGIN: &str = "sec.forms.cross_origin_submission";

const RULE_SENSITIVE_URL_PARAMS: &str = "sec.exposure.sensitive_url_parameters";

const RULE_HSTS_DURATION: &str = "sec.headers.hsts_duration";

const RULE_HSTS_PRELOAD: &str = "sec.headers.hsts_preload";

const RULE_SENSITIVE_GET_FORM: &str = "sec.forms.sensitive_get_submission";

const RULE_PRIVACY_STORAGE: &str = "sec.privacy.storage_before_consent";

const RULE_PRIVACY_THIRD_PARTY_FLOW: &str = "sec.privacy.third_party_data_flow";

const RULE_CSP_FORM_ACTION: &str = "sec.csp.missing_form_action";

const RULE_CSP_WILDCARD: &str = "sec.csp.wildcard_source";

const RULE_STACK_TRACE_LEAK: &str = "sec.headers.server_error_stack_trace";

const RULE_CONSENT_ASYMMETRY: &str = "sec.privacy.consent_banner_asymmetry";

const RULE_TRACKING_NO_BANNER: &str = "sec.privacy.tracking_without_consent_banner";

const RULE_REJECT_INEFFECTIVE: &str = "sec.privacy.reject_consent_ineffective";

const RULE_SESSION_COOKIE_HTTPONLY: &str = "sec.cookies.session_missing_httponly";

const RULE_COOKIE_INVALID_DOMAIN: &str = "sec.cookies.invalid_domain_scope";

const RULE_COOKIE_INSECURE_SAMESITE: &str = "sec.cookies.insecure_samesite_none";

const RULE_COOKIE_INCONSISTENT_ATTRS: &str = "sec.cookies.inconsistent_attributes";

const RULE_PERSISTENT_IDENTIFIERS: &str = "sec.privacy.persistent_identifiers";

const RULE_LOCALHOST_LEAK: &str = "sec.deploy.localhost_leak";

const RULE_DEBUG_HEADERS: &str = "sec.headers.debug_headers";

const RULE_SOURCE_MAP_EXPOSURE: &str = "sec.deploy.source_map_exposure";

const RULE_CONSENT_WIRING: &str = "sec.privacy.consent_wiring";

const RULE_ANALYTICS_WITHOUT_CONSENT: &str = "sec.privacy.analytics_without_consent_wiring";

const RULE_UA_CLOAKING_INDICATOR: &str = "sec.integrity.user_agent_divergence";

const RULE_INLINE_INJECTION_INDICATORS: &str = "sec.integrity.inline_injection_indicators";

const RULE_TESTSSL_TLS_HYGIENE: &str = "sec.tls.protocol_and_cipher_hygiene";

const ALL_RULES: &[&str] = &[
    RULE_HTTPS,
    RULE_TLS_EXPIRY,
    RULE_TLS_VERIFICATION,
    RULE_HSTS,
    RULE_CSP,
    RULE_XCTO,
    RULE_XFO,
    RULE_REFERRER,
    RULE_COOKIES,
    RULE_CORS,
    RULE_MIXED_CONTENT,
    RULE_SRI,
    RULE_PERMISSIONS_POLICY,
    RULE_VERSION_DISCLOSURE,
    RULE_INSECURE_FORMS,
    RULE_EXPOSED_SECRETS,
    RULE_CROSS_ORIGIN_ISOLATION,
    RULE_SENSITIVE_CACHE,
    RULE_IFRAME_SANDBOX,
    RULE_CSP_OBJECT,
    RULE_CSP_BASE_URI,
    RULE_CSP_REPORT_ONLY,
    RULE_CSP_UNSAFE_EVAL,
    RULE_COOKIE_PREFIX,
    RULE_COOKIE_LIFETIME,
    RULE_FORM_CROSS_ORIGIN,
    RULE_SENSITIVE_URL_PARAMS,
    RULE_HSTS_DURATION,
    RULE_HSTS_PRELOAD,
    RULE_SENSITIVE_GET_FORM,
    RULE_PRIVACY_STORAGE,
    RULE_PRIVACY_THIRD_PARTY_FLOW,
    RULE_CSP_FORM_ACTION,
    RULE_CSP_WILDCARD,
    RULE_STACK_TRACE_LEAK,
    RULE_CONSENT_ASYMMETRY,
    RULE_TRACKING_NO_BANNER,
    RULE_REJECT_INEFFECTIVE,
    RULE_SESSION_COOKIE_HTTPONLY,
    RULE_COOKIE_INVALID_DOMAIN,
    RULE_COOKIE_INSECURE_SAMESITE,
    RULE_COOKIE_INCONSISTENT_ATTRS,
    RULE_PERSISTENT_IDENTIFIERS,
    RULE_LOCALHOST_LEAK,
    RULE_DEBUG_HEADERS,
    RULE_SOURCE_MAP_EXPOSURE,
    RULE_CONSENT_WIRING,
    RULE_ANALYTICS_WITHOUT_CONSENT,
    RULE_UA_CLOAKING_INDICATOR,
    RULE_INLINE_INJECTION_INDICATORS,
];

const VALID_REFERRER_POLICIES: &[&str] = &[
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

/// Evaluates `testssl.sh` TLS protocol, cipher, and chain diagnostics when available.
pub fn analyse_testssl_outcome(
    outcome: &CollectorOutcome<TestsslEvidence>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let data = match outcome {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => data,
        CollectorOutcome::Skipped { reason } => {
            checks.push(CheckStatus::skipped(
                RULE_TESTSSL_TLS_HYGIENE,
                EvidenceLevel::Source,
                reason.clone(),
            ));
            return;
        }
        CollectorOutcome::Unavailable { reason } => {
            checks.push(CheckStatus::unavailable(
                RULE_TESTSSL_TLS_HYGIENE,
                EvidenceLevel::Source,
                reason.clone(),
            ));
            return;
        }
        CollectorOutcome::Failed { error } => {
            checks.push(CheckStatus::unavailable(
                RULE_TESTSSL_TLS_HYGIENE,
                EvidenceLevel::Source,
                error.clone(),
            ));
            return;
        }
    };

    if data.findings.is_empty() && data.weak_protocols.is_empty() {
        checks.push(CheckStatus::passed(
            RULE_TESTSSL_TLS_HYGIENE,
            EvidenceLevel::Source,
        ));
        return;
    }

    let has_high = !data.weak_protocols.is_empty()
        || data
            .findings
            .iter()
            .any(|f| matches!(f.severity.as_str(), "HIGH" | "CRITICAL" | "FATAL"));
    let severity = if has_high {
        Severity::High
    } else {
        Severity::Medium
    };

    let sample = data
        .findings
        .iter()
        .take(3)
        .map(|f| format!("{} [{}]: {}", f.id, f.severity, f.finding))
        .collect::<Vec<_>>()
        .join("; ");

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_TESTSSL_TLS_HYGIENE),
        category: FindingCategory::Security,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity,
        confidence: Confidence::High,
        title: format!(
            "TLS protocol or cipher weaknesses reported by testssl.sh ({})",
            data.findings.len()
        ),
        summary: format!(
            "testssl.sh reported {} finding(s) for {} (weak protocols: {}): {sample}.",
            data.findings.len(),
            data.target,
            if data.weak_protocols.is_empty() {
                "none".to_owned()
            } else {
                data.weak_protocols.join(", ")
            }
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::TlsCertificate,
            format!(
                "testssl_target={}; findings={}; sample={sample}",
                data.target,
                data.findings.len()
            ),
        )],
        remediation: Some(
            "Disable deprecated TLS/SSL protocols (SSLv2/SSLv3/TLS 1.0/TLS 1.1) and weak cipher suites, keeping TLS 1.2+ with AEAD ciphers enabled.".to_owned(),
        ),
    });
    checks.push(CheckStatus::failed(
        RULE_TESTSSL_TLS_HYGIENE,
        EvidenceLevel::Source,
    ));
}

/// Evaluates passive HTTPS and HTTP security-header posture over `snapshot`.
#[must_use]
pub fn analyse(snapshot: &EvidenceSnapshot) -> AnalyserResult {
    analyse_with_document(snapshot, None)
}

fn check_hsts_policies(
    http: &crate::domain::HttpEvidence,
    uses_https: bool,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    check_hsts_duration(http, uses_https, findings, checks);
    check_hsts_preload(http, uses_https, findings, checks);
}

/// Evaluates passive HTTPS, HTTP security headers, and optional source-DOM security checks.
#[must_use]
pub fn analyse_with_document(
    snapshot: &EvidenceSnapshot,
    obs: Option<&DocumentObservations>,
) -> AnalyserResult {
    let http = match require_http(snapshot) {
        Ok(http) => http,
        Err(reason) => {
            let reason = reason.to_string();
            if matches!(
                snapshot.tls,
                CollectorOutcome::Captured { .. } | CollectorOutcome::Partial { .. }
            ) {
                let mut findings = Vec::new();
                let mut checks = Vec::new();
                check_tls_expiry(snapshot, &mut findings, &mut checks);
                check_tls_verification(snapshot, &mut findings, &mut checks);
                for &rule_id in ALL_RULES {
                    if rule_id != RULE_TLS_EXPIRY && rule_id != RULE_TLS_VERIFICATION {
                        checks.push(CheckStatus::skipped(
                            rule_id,
                            EvidenceLevel::Source,
                            reason.clone(),
                        ));
                    }
                }
                return AnalyserResult {
                    dwarf_id: DwarfId::Sicherheits,
                    findings,
                    checks,
                };
            }
            return skip_all(
                DwarfId::Sicherheits,
                ALL_RULES,
                EvidenceLevel::Source,
                &reason,
            );
        }
    };

    let mut findings = Vec::new();
    let mut checks = Vec::new();

    let uses_https = http.final_url.starts_with("https://");
    check_https(http, uses_https, &mut findings, &mut checks);
    check_tls_expiry(snapshot, &mut findings, &mut checks);
    check_tls_verification(snapshot, &mut findings, &mut checks);
    check_hsts(http, uses_https, &mut findings, &mut checks);
    check_csp(http, obs, &mut findings, &mut checks);
    check_xcto(http, &mut findings, &mut checks);
    check_xfo(http, &mut findings, &mut checks);
    check_referrer_policy(http, &mut findings, &mut checks);
    check_cookies(http, uses_https, &mut findings, &mut checks);
    check_cors(http, &mut findings, &mut checks);
    check_permissions_policy(http, &mut findings, &mut checks);
    check_version_disclosure(http, obs, &mut findings, &mut checks);
    check_exposed_secrets(http, &mut findings, &mut checks);
    check_cross_origin_isolation(http, &mut findings, &mut checks);
    check_csp_directives(http, &mut findings, &mut checks);
    check_cookie_attributes(http, &mut findings, &mut checks);
    check_session_cookie_httponly(http, &mut findings, &mut checks);
    check_sensitive_url_params(http, &mut findings, &mut checks);
    check_hsts_policies(http, uses_https, &mut findings, &mut checks);
    check_privacy_browser_signals(&snapshot.browser, &mut findings, &mut checks);
    check_stack_trace_leak(http, &mut findings, &mut checks);
    check_debug_headers(http, &mut findings, &mut checks);
    check_source_map_exposure(http, &mut findings, &mut checks);
    check_site_integrity_ua_divergence(snapshot, &mut findings, &mut checks);
    check_site_integrity_inline_indicators(http, obs, &mut findings, &mut checks);

    if let Some(doc) = obs {
        check_mixed_content(http, uses_https, doc, &mut findings, &mut checks);
        check_sri(http, doc, &mut findings, &mut checks);
        check_insecure_forms(uses_https, doc, &mut findings, &mut checks);
        check_sensitive_cache(http, doc, &mut findings, &mut checks);
        check_iframe_sandbox(doc, &mut findings, &mut checks);
        check_cross_origin_forms(http, doc, &mut findings, &mut checks);
        check_sensitive_get_forms(doc, &mut findings, &mut checks);
        check_csp_form_action(http, doc, &mut findings, &mut checks);
        check_localhost_leaks(http, doc, &mut findings, &mut checks);
        check_analytics_consent_wiring(http, doc, &mut findings, &mut checks);
    } else {
        for rule in [
            RULE_MIXED_CONTENT,
            RULE_SRI,
            RULE_INSECURE_FORMS,
            RULE_SENSITIVE_CACHE,
            RULE_IFRAME_SANDBOX,
            RULE_FORM_CROSS_ORIGIN,
            RULE_SENSITIVE_GET_FORM,
            RULE_CSP_FORM_ACTION,
            RULE_LOCALHOST_LEAK,
            RULE_CONSENT_WIRING,
            RULE_ANALYTICS_WITHOUT_CONSENT,
        ] {
            checks.push(CheckStatus::skipped(
                (*rule).to_owned(),
                EvidenceLevel::Source,
                "complete HTML document observations unavailable".to_owned(),
            ));
        }
    }

    AnalyserResult {
        dwarf_id: DwarfId::Sicherheits,
        findings,
        checks,
    }
}

#[cfg(test)]
mod tests;
