//! Document checks: mixed content, subresource integrity, forms, secrets and URLs.

use crate::analysis::document::DocumentObservations;
use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};

use super::{
    RULE_EXPOSED_SECRETS, RULE_FORM_CROSS_ORIGIN, RULE_IFRAME_SANDBOX, RULE_INSECURE_FORMS,
    RULE_MIXED_CONTENT, RULE_SENSITIVE_GET_FORM, RULE_SENSITIVE_URL_PARAMS, RULE_SRI,
    RULE_STACK_TRACE_LEAK,
};

pub(super) fn check_mixed_content(
    http: &HttpEvidence,
    uses_https: bool,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if !uses_https {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_MIXED_CONTENT),
            evidence_level: EvidenceLevel::Source,
            reason: "target does not use HTTPS".to_owned(),
        });
        return;
    }

    let mut insecure_urls = Vec::new();
    for s in &obs.scripts {
        if let Some(src) = &s.src
            && src.starts_with("http://")
        {
            insecure_urls.push(src.as_str());
        }
    }
    for css in &obs.stylesheets {
        if css.href.starts_with("http://") {
            insecure_urls.push(css.href.as_str());
        }
    }
    for img in &obs.images {
        if let Some(src) = &img.src
            && src.starts_with("http://")
        {
            insecure_urls.push(src.as_str());
        }
    }
    for form in &obs.forms {
        if let Some(action) = &form.action
            && action.starts_with("http://")
        {
            insecure_urls.push(action.as_str());
        }
    }

    if insecure_urls.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_MIXED_CONTENT),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_MIXED_CONTENT),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!("Mixed content references ({}) on HTTPS page", insecure_urls.len()),
            summary: format!(
                "HTTPS page `{}` references {} insecure `http://` resource(s) or form action(s).",
                redacted_url(&http.final_url),
                insecure_urls.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("mixed_content_count={}", insecure_urls.len()),
            )],
            remediation: Some(
                "Upgrade all embedded scripts, stylesheets, images, and form actions to `https://`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_MIXED_CONTENT),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_sri(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let page_origin = url::Url::parse(&http.final_url).ok().map(|u| u.origin());

    let is_cross_origin = |raw: &str| -> bool {
        let Ok(parsed) = url::Url::parse(raw) else {
            return false;
        };
        page_origin
            .as_ref()
            .is_some_and(|origin| parsed.origin() != *origin)
    };

    let missing_script_sri = obs
        .scripts
        .iter()
        .filter(|s| s.src.as_deref().is_some_and(is_cross_origin) && s.integrity.is_none())
        .count();
    let missing_css_sri = obs
        .stylesheets
        .iter()
        .filter(|c| is_cross_origin(&c.href) && c.integrity.is_none())
        .count();

    let total_cross_origin = obs
        .scripts
        .iter()
        .filter(|s| s.src.as_deref().is_some_and(is_cross_origin))
        .count()
        + obs
            .stylesheets
            .iter()
            .filter(|c| is_cross_origin(&c.href))
            .count();

    if total_cross_origin == 0 {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_SRI),
            evidence_level: EvidenceLevel::Source,
            reason: "no cross-origin scripts or stylesheets declared".to_owned(),
        });
        return;
    }

    let missing = missing_script_sri + missing_css_sri;
    if missing == 0 {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_SRI),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SRI),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Cross-origin assets missing Subresource Integrity ({missing})"),
            summary: format!(
                "{missing_script_sri} third-party script(s) and {missing_css_sri} third-party stylesheet(s) lack an `integrity` attribute."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("missing_sri={missing}"),
            )],
            remediation: Some(
                "Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"` to static third-party CDN assets."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_SRI),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_insecure_forms(
    uses_https: bool,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.forms.is_empty() {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_INSECURE_FORMS),
            evidence_level: EvidenceLevel::Source,
            reason: "no <form> elements present".to_owned(),
        });
        return;
    }

    let insecure_action = obs.forms.iter().any(|f| {
        uses_https
            && f.action
                .as_deref()
                .is_some_and(|a| a.to_ascii_lowercase().starts_with("http://"))
    });
    let password_get = obs.forms.iter().any(|f| {
        f.has_password_input
            && f.method
                .as_deref()
                .is_none_or(|m| m.eq_ignore_ascii_case("get"))
    });

    if !insecure_action && !password_get {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_INSECURE_FORMS),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_INSECURE_FORMS),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Insecure form submission configuration".to_owned(),
            summary: format!(
                "insecure_http_action={insecure_action}; password_form_using_get={password_get}."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("insecure_action={insecure_action};password_get={password_get}"),
            )],
            remediation: Some(
                "Submit forms over `https://` and always use `method=\"POST\"` for password forms."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_INSECURE_FORMS),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_exposed_secrets(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if http.body_text.is_empty() {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_EXPOSED_SECRETS),
            evidence_level: EvidenceLevel::Source,
            reason: "empty response body".to_owned(),
        });
        return;
    }

    let mut matched = Vec::new();
    let body = &http.body_text;
    let private_keys = [
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----",
    ];
    if private_keys.iter().any(|marker| body.contains(marker)) {
        matched.push("private_key_block");
    }
    let token_prefixes: &[(&str, usize, &str)] = &[
        ("sk_live_", 16, "stripe_live_secret_prefix"),
        ("rk_live_", 16, "stripe_restricted_key_prefix"),
        ("ghp_", 16, "github_pat_prefix"),
        ("gho_", 16, "github_oauth_prefix"),
        ("github_pat_", 20, "github_fine_grained_pat"),
        ("sk-proj-", 20, "openai_project_secret_key"),
        ("sk-ant-api", 20, "anthropic_api_key"),
        ("AIza", 30, "google_api_key"),
        ("xoxb-", 16, "slack_bot_token"),
        ("xoxp-", 16, "slack_user_token"),
        ("SG.", 20, "sendgrid_api_key"),
    ];
    for &(prefix, min_suffix, label) in token_prefixes {
        if has_token_with_prefix(body, prefix, min_suffix) {
            matched.push(label);
        }
    }
    if let Some(idx) = body.find("AKIA") {
        let rest = &body[idx + 4..];
        if rest.len() >= 16
            && rest[..16]
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            matched.push("aws_access_key_id");
        }
    }

    if matched.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_EXPOSED_SECRETS),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_EXPOSED_SECRETS),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Critical,
            confidence: Confidence::High,
            title: format!("Potential exposed credential/secret patterns ({})", matched.len()),
            summary: format!("Matched secret indicator(s): {}.", matched.join(", ")),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("secret_indicators={}", matched.join(",")),
            )],
            remediation: Some(
                "Rotate any exposed credentials immediately and remove secrets from client-side responses."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_EXPOSED_SECRETS),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn has_token_with_prefix(body: &str, prefix: &str, min_suffix: usize) -> bool {
    let mut cursor = 0usize;
    while let Some(rel) = body[cursor..].find(prefix) {
        let after = &body[cursor + rel + prefix.len()..];
        let token_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.'))
            .count();
        if token_len >= min_suffix {
            return true;
        }
        cursor += rel + prefix.len();
    }
    false
}

pub(super) fn check_iframe_sandbox(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if obs.iframes_without_sandbox == 0 {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_IFRAME_SANDBOX),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_IFRAME_SANDBOX),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("<iframe> elements without sandbox ({})", obs.iframes_without_sandbox),
            summary: format!(
                "{} <iframe> element(s) do not specify a `sandbox` attribute.",
                obs.iframes_without_sandbox
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("iframes_without_sandbox={}", obs.iframes_without_sandbox),
            )],
            remediation: Some(
                "Add a restrictive `sandbox` attribute to embedded <iframe> elements where possible."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_IFRAME_SANDBOX),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_stack_trace_leak(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if http.body_truncated || http.body_text.trim().is_empty() {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_STACK_TRACE_LEAK),
            evidence_level: EvidenceLevel::Source,
            reason: "complete response body unavailable".to_owned(),
        });
        return;
    }

    let signatures = [
        "Traceback (most recent call last):",
        "Exception in thread ",
        "SQLSTATE[",
        "NullReferenceException",
        "Werkzeug Debugger",
        "ActionController::RoutingError",
        "Fatal error:",
    ];
    let matched = signatures
        .into_iter()
        .find(|sig| http.body_text.contains(sig));

    let Some(sig) = matched else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_STACK_TRACE_LEAK),
            evidence_level: EvidenceLevel::Source,
        });
        return;
    };

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_STACK_TRACE_LEAK),
        category: FindingCategory::Security,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::High,
        confidence: Confidence::High,
        title: "Server stack trace or debug signature exposed in response".to_owned(),
        summary: format!("Response body contains server debug signature `{sig}`."),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpBody,
            format!("stack_trace_signature={sig}"),
        )],
        remediation: Some(
            "Disable framework debug pages in production and return generic error responses."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId::new(RULE_STACK_TRACE_LEAK),
        evidence_level: EvidenceLevel::Source,
    });
}

pub(super) fn check_cross_origin_forms(
    http: &HttpEvidence,
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let Some(page_host) = url::Url::parse(&http.final_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
    else {
        return;
    };

    let cross_origin: Vec<&str> = obs
        .forms
        .iter()
        .filter_map(|f| f.action.as_deref())
        .filter(|act| {
            url::Url::parse(act)
                .ok()
                .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                .is_some_and(|h| h != page_host)
        })
        .collect();

    if cross_origin.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_FORM_CROSS_ORIGIN),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_FORM_CROSS_ORIGIN),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Heuristic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: format!("Forms submitting to external origins ({})", cross_origin.len()),
            summary: format!(
                "{} <form> element(s) submit to a different host than `{page_host}`.",
                cross_origin.len()
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("cross_origin_forms={}", cross_origin.len()),
            )],
            remediation: Some(
                "Verify external form action targets are authorised and covered by CSP `form-action`."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_FORM_CROSS_ORIGIN),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn redacted_url(raw: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(raw) {
        if parsed.query().is_some() {
            parsed.set_query(Some("redacted"));
        }
        return parsed.to_string();
    }
    raw.split('?').next().unwrap_or(raw).to_owned()
}

pub(super) fn check_sensitive_url_params(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    const SENSITIVE_KEYS: &[&str] = &[
        "token",
        "access_token",
        "auth",
        "secret",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "session_id",
        "sid",
    ];
    let Ok(parsed) = url::Url::parse(&http.final_url) else {
        return;
    };
    let matched: Vec<String> = parsed
        .query_pairs()
        .filter_map(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            SENSITIVE_KEYS.contains(&lower.as_str()).then_some(lower)
        })
        .collect();

    if matched.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_SENSITIVE_URL_PARAMS),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SENSITIVE_URL_PARAMS),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Sensitive parameter names detected in URL query string".to_owned(),
            summary: format!(
                "Final URL contains sensitive query parameter key(s): {} (values redacted).",
                matched.join(", ")
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpStatus,
                format!("sensitive_query_keys={}", matched.join(",")),
            )],
            remediation: Some(
                "Move credentials, tokens, and session identifiers out of URL query strings into headers or POST bodies."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_SENSITIVE_URL_PARAMS),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn check_sensitive_get_forms(
    obs: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let get_pwd_forms = obs
        .forms
        .iter()
        .filter(|f| f.has_password_input && f.method.as_deref().unwrap_or("get") == "get")
        .count();

    if get_pwd_forms == 0 {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_SENSITIVE_GET_FORM),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_SENSITIVE_GET_FORM),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!("Password form using HTTP GET method ({get_pwd_forms})"),
            summary: format!(
                "{get_pwd_forms} <form> with a password input submits via GET (explicit or default), exposing credentials in URLs and logs."
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpBody,
                format!("password_get_forms={get_pwd_forms}"),
            )],
            remediation: Some("Set `method=\"POST\"` on all authentication and password forms.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_SENSITIVE_GET_FORM),
            evidence_level: EvidenceLevel::Source,
        });
    }
}
