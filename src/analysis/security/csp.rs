//! Content-Security-Policy parsing and directive checks.

use crate::analysis::document::DocumentObservations;
use crate::analysis::header_value;
use crate::domain::{
    CheckStatus, Confidence, EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory,
    FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};

use super::dom::redacted_url;
use super::{
    RULE_CSP, RULE_CSP_BASE_URI, RULE_CSP_FORM_ACTION, RULE_CSP_OBJECT, RULE_CSP_REPORT_ONLY,
    RULE_CSP_UNSAFE_EVAL, RULE_CSP_WILDCARD,
};

pub(super) fn check_csp(
    http: &HttpEvidence,
    obs: Option<&DocumentObservations>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let mut policies: Vec<&str> = http
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("content-security-policy"))
        .map(|h| h.value.trim())
        .filter(|v| !v.is_empty())
        .collect();
    if let Some(meta_csp) = obs
        .and_then(|o| o.meta_csp.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        policies.push(meta_csp);
    }

    if policies.is_empty() {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CSP),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Missing Content-Security-Policy (CSP) header".to_owned(),
            summary: format!(
                "Response from {} did not include `content-security-policy`.",
                redacted_url(&http.final_url)
            ),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                "content-security-policy=absent",
            )],
            remediation: Some(
                "Define a restrictive Content-Security-Policy header to mitigate XSS.".to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_CSP),
            evidence_level: EvidenceLevel::Source,
        });
        return;
    }

    let joined = policies.join("; ");
    let lower = joined.to_ascii_lowercase();
    let has_unsafe = lower.contains("'unsafe-inline'") || lower.contains("'unsafe-eval'");
    if has_unsafe {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CSP),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "Permissive Content-Security-Policy directives".to_owned(),
            summary: "Content-Security-Policy allows `'unsafe-inline'` or `'unsafe-eval'`, weakening XSS protection.".to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                format!("content-security-policy={joined}"),
            )],
            remediation: Some(
                "Replace `'unsafe-inline'` and `'unsafe-eval'` with nonces or hashes where feasible."
                    .to_owned(),
            ),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_CSP),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_CSP),
            evidence_level: EvidenceLevel::Source,
        });
    }
}

pub(super) fn parse_csp_directives(raw: &str) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut map = std::collections::BTreeMap::new();
    for part in raw.split(';') {
        let mut tokens = part.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        let key = name.to_ascii_lowercase();
        let values: Vec<String> = tokens.map(str::to_ascii_lowercase).collect();
        map.entry(key).or_insert(values);
    }
    map
}

pub(super) fn check_csp_directives(
    http: &HttpEvidence,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let enforced = header_value(http, "content-security-policy");
    let report_only = header_value(http, "content-security-policy-report-only");

    if enforced.is_none() && report_only.is_some() {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CSP_REPORT_ONLY),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "CSP is Report-Only without an enforced policy".to_owned(),
            summary: "Response sends `Content-Security-Policy-Report-Only` without an enforced `Content-Security-Policy` header.".to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                "csp_report_only=true;csp_enforced=false",
            )],
            remediation: Some("Promote tested CSP directives to `Content-Security-Policy`.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_CSP_REPORT_ONLY),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_CSP_REPORT_ONLY),
            evidence_level: EvidenceLevel::Source,
        });
    }

    let Some(raw_csp) = enforced else {
        for rule in [
            RULE_CSP_OBJECT,
            RULE_CSP_BASE_URI,
            RULE_CSP_UNSAFE_EVAL,
            RULE_CSP_WILDCARD,
        ] {
            checks.push(CheckStatus::Skipped {
                rule_id: RuleId::new((*rule).to_owned()),
                evidence_level: EvidenceLevel::Source,
                reason: "Content-Security-Policy header absent".to_owned(),
            });
        }
        return;
    };

    let directives = parse_csp_directives(raw_csp);
    let default_is_none = directives
        .get("default-src")
        .is_some_and(|v| v.iter().any(|t| t == "'none'"));

    let object_missing = !default_is_none && !directives.contains_key("object-src");
    if object_missing {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CSP_OBJECT),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "CSP omits object-src restriction".to_owned(),
            summary: "Content-Security-Policy does not declare `object-src 'none'` (or `default-src 'none'`).".to_owned(),
            evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpHeaders, "csp_missing=object-src")],
            remediation: Some("Add `object-src 'none'` to block legacy plugin execution.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_CSP_OBJECT),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_CSP_OBJECT),
            evidence_level: EvidenceLevel::Source,
        });
    }

    if directives.contains_key("base-uri") {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_CSP_BASE_URI),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CSP_BASE_URI),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Low,
            confidence: Confidence::High,
            title: "CSP omits base-uri restriction".to_owned(),
            summary: "Content-Security-Policy lacks `base-uri`, leaving relative script URLs exposed to `<base>` injection.".to_owned(),
            evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpHeaders, "csp_missing=base-uri")],
            remediation: Some("Add `base-uri 'self'` or `base-uri 'none'` to Content-Security-Policy.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_CSP_BASE_URI),
            evidence_level: EvidenceLevel::Source,
        });
    }

    check_csp_unsafe_eval(&directives, findings, checks);
    check_csp_wildcard(&directives, findings, checks);
}

pub(super) fn check_csp_wildcard(
    directives: &std::collections::BTreeMap<String, Vec<String>>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let risky = [
        "default-src",
        "script-src",
        "style-src",
        "object-src",
        "connect-src",
        "frame-src",
        "form-action",
    ];
    let wildcard_dirs: Vec<&str> = risky
        .into_iter()
        .filter(|dir| {
            directives
                .get(*dir)
                .is_some_and(|vals| vals.iter().any(|t| t == "*"))
        })
        .collect();

    if wildcard_dirs.is_empty() {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_CSP_WILDCARD),
            evidence_level: EvidenceLevel::Source,
        });
        return;
    }

    let high_risk = wildcard_dirs
        .iter()
        .any(|d| matches!(*d, "default-src" | "script-src" | "object-src"));
    let joined = wildcard_dirs.join(", ");
    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_CSP_WILDCARD),
        category: FindingCategory::Security,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: if high_risk {
            Severity::High
        } else {
            Severity::Medium
        },
        confidence: Confidence::High,
        title: format!("CSP uses wildcard `*` in {joined}"),
        summary: format!(
            "Content-Security-Policy permits wildcard `*` source in directive(s): {joined}."
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpHeaders,
            format!("csp_wildcard={joined}"),
        )],
        remediation: Some(
            "Replace wildcard `*` CSP sources with explicit trusted origins or `'self'`."
                .to_owned(),
        ),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId::new(RULE_CSP_WILDCARD),
        evidence_level: EvidenceLevel::Source,
    });
}

pub(super) fn check_csp_form_action(
    http: &HttpEvidence,
    doc: &DocumentObservations,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    if doc.forms.is_empty() {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_CSP_FORM_ACTION),
            evidence_level: EvidenceLevel::Source,
            reason: "no <form> elements present".to_owned(),
        });
        return;
    }
    let Some(raw_csp) = header_value(http, "content-security-policy")
        .map(str::trim)
        .filter(|v| !v.is_empty())
    else {
        checks.push(CheckStatus::Skipped {
            rule_id: RuleId::new(RULE_CSP_FORM_ACTION),
            evidence_level: EvidenceLevel::Source,
            reason: "Content-Security-Policy header absent".to_owned(),
        });
        return;
    };

    let directives = parse_csp_directives(raw_csp);
    if directives.contains_key("form-action") {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_CSP_FORM_ACTION),
            evidence_level: EvidenceLevel::Source,
        });
        return;
    }

    findings.push(Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(RULE_CSP_FORM_ACTION),
        category: FindingCategory::Security,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity: Severity::Low,
        confidence: Confidence::High,
        title: "CSP omits form-action restriction on page with forms".to_owned(),
        summary: format!(
            "Document contains {} <form> element(s), but Content-Security-Policy omits `form-action`.",
            doc.forms.len()
        ),
        evidence_refs: vec![EvidenceRef::new(
            EvidenceSource::HttpHeaders,
            format!("forms={};csp_missing=form-action", doc.forms.len()),
        )],
        remediation: Some("Add `form-action 'self'` (plus authorised destinations) to CSP.".to_owned()),
    });
    checks.push(CheckStatus::Failed {
        rule_id: RuleId::new(RULE_CSP_FORM_ACTION),
        evidence_level: EvidenceLevel::Source,
    });
}

pub(super) fn check_csp_unsafe_eval(
    directives: &std::collections::BTreeMap<String, Vec<String>>,
    findings: &mut Vec<Finding>,
    checks: &mut Vec<CheckStatus>,
) {
    let script_vals = directives
        .get("script-src")
        .or_else(|| directives.get("default-src"));
    if script_vals.is_some_and(|v| v.iter().any(|t| t == "'unsafe-eval'")) {
        findings.push(Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(RULE_CSP_UNSAFE_EVAL),
            category: FindingCategory::Security,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "CSP permits 'unsafe-eval'".to_owned(),
            summary:
                "Effective script policy allows `'unsafe-eval'`, enabling dynamic code evaluation."
                    .to_owned(),
            evidence_refs: vec![EvidenceRef::new(
                EvidenceSource::HttpHeaders,
                "csp_directive='unsafe-eval'",
            )],
            remediation: Some("Remove `'unsafe-eval'` from `script-src`.".to_owned()),
        });
        checks.push(CheckStatus::Failed {
            rule_id: RuleId::new(RULE_CSP_UNSAFE_EVAL),
            evidence_level: EvidenceLevel::Source,
        });
    } else {
        checks.push(CheckStatus::Passed {
            rule_id: RuleId::new(RULE_CSP_UNSAFE_EVAL),
            evidence_level: EvidenceLevel::Source,
        });
    }
}
