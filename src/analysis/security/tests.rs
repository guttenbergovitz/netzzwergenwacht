use super::*;
use crate::domain::CaaLookupOutcome;
use crate::domain::{
    AuditTarget, CollectorOutcome, HttpEvidence, HttpHeader, Measurement, MeasurementUnit,
    TargetPolicy, TlsEvidence,
};

fn snapshot_with_headers(final_url: &str, headers: Vec<(&str, &str)>) -> EvidenceSnapshot {
    let target = AuditTarget::parse(final_url, TargetPolicy::PublicOnly).unwrap();
    let tls = if final_url.starts_with("https://") {
        CollectorOutcome::Captured {
            data: TlsEvidence {
                subject: "CN=example.com".to_owned(),
                issuer: "CN=Example CA".to_owned(),
                not_before_unix_secs: Some(1_700_000_000),
                not_after_unix_secs: 2_000_000_000,
                days_until_expiry: 90,
                san_entries: vec!["example.com".to_owned()],
                signature_algorithm: Some("sha256WithRSAEncryption".to_owned()),
                public_key_algorithm: Some("rsaEncryption".to_owned()),
                self_signed: false,
                caa_records: Vec::new(),
                caa_query_succeeded: false,
                caa_lookup_outcome: CaaLookupOutcome::NotAttempted,
                caa_doh_endpoint: None,
                protocol_version: None,
                negotiated_cipher: None,
                dns_elapsed_ms: None,
                handshake_completed: false,
                probe_provenance: None,
            },
        }
    } else {
        CollectorOutcome::Skipped {
            reason: "target did not use HTTPS".to_owned(),
        }
    };
    EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: final_url.to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: headers
                    .into_iter()
                    .map(|(n, v)| HttpHeader {
                        name: n.to_owned(),
                        value: v.to_owned(),
                    })
                    .collect(),
                elapsed_ms: Measurement::Measured {
                    value: 15,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 0,
                body_truncated: false,
                body_text: String::new(),
            },
        },
        tls,
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

#[test]
fn passes_all_checks_when_https_and_valid_headers_present() {
    let snap = snapshot_with_headers(
        "https://example.com/",
        vec![
            (
                "strict-transport-security",
                "max-age=31536000; includeSubDomains; preload",
            ),
            (
                "content-security-policy",
                "default-src 'self'; object-src 'none'; base-uri 'self'",
            ),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            ("permissions-policy", "geolocation=()"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cross-origin-resource-policy", "same-origin"),
        ],
    );
    let result = analyse(&snap);
    assert_eq!(result.findings.len(), 0);
    assert_eq!(result.checks.len(), ALL_RULES.len());
    assert!(
        result
            .checks
            .iter()
            .all(|c| matches!(c, CheckStatus::Passed { .. } | CheckStatus::Skipped { .. }))
    );
}

#[test]
fn rejects_hsts_max_age_zero_and_unsafe_csp_and_invalid_xfo() {
    let snap = snapshot_with_headers(
        "https://example.com/",
        vec![
            ("strict-transport-security", "max-age=0"),
            (
                "content-security-policy",
                "default-src 'self' 'unsafe-inline'",
            ),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "ALLOW-FROM https://evil.example"),
            ("referrer-policy", "unsafe-url"),
        ],
    );
    let result = analyse(&snap);
    let failed_ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(failed_ids.contains(&RULE_HSTS));
    assert!(failed_ids.contains(&RULE_CSP));
    assert!(failed_ids.contains(&RULE_XFO));
    assert!(failed_ids.contains(&RULE_REFERRER));
}

#[test]
fn flags_http_and_skips_hsts() {
    let snap = snapshot_with_headers("http://example.com/", Vec::new());
    let result = analyse(&snap);
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_HTTPS)
    );
    assert!(result.checks.iter().any(|c| {
        matches!(c, CheckStatus::Skipped { rule_id, .. } if rule_id.as_str() == RULE_HSTS)
    }));
}

#[test]
fn flags_insecure_cookies_cors_mixed_content_and_missing_sri() {
    let mut snap = snapshot_with_headers(
        "https://example.com/",
        vec![
            ("set-cookie", "sid=abc123; Path=/"),
            ("access-control-allow-origin", "*"),
            ("access-control-allow-credentials", "true"),
        ],
    );
    let html = r#"<html><head>
        <script src="https://cdn.other.org/lib.js"></script>
        <link rel="stylesheet" href="http://insecure.example.net/app.css">
    </head><body></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let result = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_COOKIES));
    assert!(ids.contains(&RULE_CORS));
    assert!(ids.contains(&RULE_MIXED_CONTENT));
    assert!(ids.contains(&RULE_SRI));
}

#[test]
fn flags_permissions_policy_version_disclosure_insecure_forms_and_secrets() {
    let mut snap = snapshot_with_headers(
        "https://example.com/",
        vec![("server", "nginx/1.24.0"), ("x-powered-by", "PHP/8.2.0")],
    );
    let html = r#"<html><head><meta name="generator" content="WordPress 6.5"></head><body>
        <form action="http://example.com/login" method="GET"><input type="password"></form>
        <script>const k = "sk_live_TESTONLY000000000000";</script>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let result = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_PERMISSIONS_POLICY));
    assert!(ids.contains(&RULE_VERSION_DISCLOSURE));
    assert!(ids.contains(&RULE_INSECURE_FORMS));
    assert!(ids.contains(&RULE_EXPOSED_SECRETS));
}

#[test]
fn flags_cross_origin_isolation_sensitive_cache_and_iframe_sandbox() {
    let mut snap = snapshot_with_headers("https://example.com/", Vec::new());
    let html = r#"<html><body>
        <form action="https://example.com/login" method="POST"><input type="password"></form>
        <iframe src="https://embed.example.org/frame" title="Embed"></iframe>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let result = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_CROSS_ORIGIN_ISOLATION));
    assert!(ids.contains(&RULE_SENSITIVE_CACHE));
    assert!(ids.contains(&RULE_IFRAME_SANDBOX));
}

#[test]
fn flags_csp_directives_cookie_prefixes_cross_origin_forms_and_sensitive_url_params() {
    let mut snap = snapshot_with_headers(
        "https://example.com/callback?access_token=REDACTED_TEST_VAL",
        vec![
            (
                "content-security-policy",
                "default-src 'self'; script-src 'self' 'unsafe-eval'",
            ),
            ("set-cookie", "__Host-sid=abc; Path=/app; Max-Age=40000000"),
        ],
    );
    let html = r#"<html><body>
        <form action="https://other.example.net/submit" method="POST"></form>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let result = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_CSP_OBJECT));
    assert!(ids.contains(&RULE_CSP_BASE_URI));
    assert!(ids.contains(&RULE_CSP_UNSAFE_EVAL));
    assert!(ids.contains(&RULE_COOKIE_PREFIX));
    assert!(ids.contains(&RULE_COOKIE_LIFETIME));
    assert!(ids.contains(&RULE_FORM_CROSS_ORIGIN));
    assert!(ids.contains(&RULE_SENSITIVE_URL_PARAMS));
    // Ensure sensitive query parameter value is never reproduced in findings
    assert!(
        result
            .findings
            .iter()
            .all(|f| !f.summary.contains("REDACTED_TEST_VAL"))
    );
}

#[test]
fn flags_short_hsts_duration_and_sensitive_get_form() {
    let mut snap = snapshot_with_headers(
        "https://example.com/",
        vec![("strict-transport-security", "max-age=86400")],
    );
    let html = r#"<html><body>
        <form action="https://example.com/login" method="GET"><input type="password"></form>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let result = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_HSTS_DURATION));
    assert!(ids.contains(&RULE_SENSITIVE_GET_FORM));
}

#[test]
fn flags_privacy_storage_and_third_party_tracking_before_consent() {
    let mut snap = snapshot_with_headers("https://example.com/", Vec::new());
    snap.browser = CollectorOutcome::Captured {
        data: crate::domain::BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            storage_summary: Some(crate::domain::PrivacyStorageSummary {
                local_storage_keys: 2,
                session_storage_keys: 0,
                document_cookie_count: 1,
            }),
            resources: vec![crate::domain::ResourceTimingObs {
                url: "https://www.googletagmanager.com/gtm.js".to_owned(),
                resource_type: "script".to_owned(),
                ..crate::domain::ResourceTimingObs::default()
            }],
            ..crate::domain::BrowserEvidence::default()
        },
    };
    let result = analyse(&snap);
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_PRIVACY_STORAGE));
    assert!(ids.contains(&RULE_PRIVACY_THIRD_PARTY_FLOW));
}

#[test]
fn flags_csp_wildcard_missing_form_action_and_stack_trace_leak() {
    let mut snap = snapshot_with_headers(
        "https://example.com/",
        vec![(
            "content-security-policy",
            "default-src *; object-src 'none'",
        )],
    );
    let html = "<html><body><form action=\"/go\"><input type=\"text\"></form><pre>Traceback (most recent call last):</pre></body></html>";
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let obs = DocumentObservations::from_html(html);
    let result = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_CSP_WILDCARD));
    assert!(ids.contains(&RULE_CSP_FORM_ACTION));
    assert!(ids.contains(&RULE_STACK_TRACE_LEAK));
}

#[test]
fn flags_consent_banner_asymmetry_and_tracking_without_banner() {
    let mut snap = snapshot_with_headers("https://example.com/", Vec::new());
    snap.browser = CollectorOutcome::Captured {
        data: crate::domain::BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            consent_banner: Some(crate::domain::ConsentBannerObs {
                banner_detected: true,
                has_accept_action: true,
                has_reject_action: false,
                ..crate::domain::ConsentBannerObs::default()
            }),
            ..crate::domain::BrowserEvidence::default()
        },
    };
    let res = analyse(&snap);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_CONSENT_ASYMMETRY)
    );

    if let CollectorOutcome::Captured { data } = &mut snap.browser {
        data.consent_banner = Some(crate::domain::ConsentBannerObs {
            banner_detected: false,
            has_accept_action: false,
            has_reject_action: false,
            ..crate::domain::ConsentBannerObs::default()
        });
        data.storage_summary = Some(crate::domain::PrivacyStorageSummary {
            local_storage_keys: 1,
            session_storage_keys: 0,
            document_cookie_count: 2,
        });
    }
    let res2 = analyse(&snap);
    assert!(
        res2.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_TRACKING_NO_BANNER)
    );
}

#[test]
fn flags_session_cookie_missing_httponly() {
    let snap = snapshot_with_headers(
        "https://example.com/",
        vec![("set-cookie", "session_id=abc123; Secure; Path=/")],
    );
    let res = analyse(&snap);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_SESSION_COOKIE_HTTPONLY)
    );
}

#[test]
fn flags_ineffective_reject_consent_button() {
    let mut snap = snapshot_with_headers("https://example.com/", Vec::new());
    snap.browser = CollectorOutcome::Captured {
        data: crate::domain::BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            consent_banner: Some(crate::domain::ConsentBannerObs {
                banner_detected: true,
                has_accept_action: true,
                has_reject_action: true,
                banner_dismissed_after_reject: Some(false),
                cookies_after_reject: Some(1),
                local_storage_after_reject: Some(1),
            }),
            ..crate::domain::BrowserEvidence::default()
        },
    };
    let res = analyse(&snap);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_REJECT_INEFFECTIVE)
    );
}

#[test]
fn flags_localhost_leaks_on_public_target_and_skips_on_local_target() {
    let mut snap = snapshot_with_headers("https://example.com/", Vec::new());
    let html = r#"<!doctype html><html><body>
        <script src="http://localhost:3000/bundle.js"></script>
        <a href="http://127.0.0.1:8080/admin">Admin</a>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let result = analyse_with_document(&snap, Some(&obs));
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_LOCALHOST_LEAK)
    );

    let local_target =
        AuditTarget::parse("http://127.0.0.1:8080/", TargetPolicy::AllowPrivate).unwrap();
    let mut local_snap = EvidenceSnapshot {
        target: local_target,
        ..snap
    };
    if let CollectorOutcome::Captured { data } = &mut local_snap.http {
        data.final_url = "http://127.0.0.1:8080/".to_owned();
    }
    let local_res = analyse_with_document(&local_snap, Some(&obs));
    assert!(local_res.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Skipped { rule_id, .. } if rule_id.as_str() == RULE_LOCALHOST_LEAK
    )));
}

#[test]
fn flags_debug_headers_and_source_map_exposure() {
    let mut snap = snapshot_with_headers("https://example.com/", vec![("X-Debug-Token", "abc123")]);
    let html = "<html><body><script>console.log(1);\n//# sourceMappingURL=app.js.map</script></body></html>";
    let obs = DocumentObservations::from_html(html);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let res = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_DEBUG_HEADERS));
    assert!(ids.contains(&RULE_SOURCE_MAP_EXPOSURE));
}

#[test]
fn expired_tls_partial_without_http_still_emits_critical_expiry_finding() {
    use crate::domain::{AuditTarget, CaaLookupOutcome, TargetPolicy, TlsEvidence};

    let target =
        AuditTarget::parse("https://expired.example/", TargetPolicy::PublicOnly).expect("target");
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Failed {
            error: "HTTP request failed: certificate expired".to_owned(),
        },
        tls: CollectorOutcome::Partial {
            data: TlsEvidence {
                subject: "CN=expired.example".to_owned(),
                issuer: "CN=Example CA".to_owned(),
                not_before_unix_secs: Some(1_600_000_000),
                not_after_unix_secs: 1_699_800_000,
                days_until_expiry: -2,
                san_entries: vec!["expired.example".to_owned()],
                signature_algorithm: None,
                public_key_algorithm: None,
                self_signed: false,
                caa_records: Vec::new(),
                caa_query_succeeded: false,
                caa_lookup_outcome: CaaLookupOutcome::NotAttempted,
                caa_doh_endpoint: None,
                protocol_version: None,
                negotiated_cipher: None,
                dns_elapsed_ms: None,
                handshake_completed: false,
                probe_provenance: None,
            },
            warnings: vec![
                "TLS verification failed (CaUsedAsEndEntity); captured via diagnostic probe"
                    .to_owned(),
            ],
        },
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let res = analyse(&snap);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_TLS_EXPIRY && f.severity == Severity::Critical),
        "expected critical sec.tls.certificate_expiry finding, got: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_TLS_VERIFICATION && f.severity == Severity::High),
        "expected high sec.tls.certificate_verification finding, got: {:?}",
        res.findings
    );
}

#[test]
fn consent_wiring_observed_in_inline_scripts() {
    let mut snap = snapshot_with_headers("https://example.com/", vec![]);
    let html = r"<html><head>
        <script>
            window.dataLayer = window.dataLayer || [];
            function gtag(){dataLayer.push(arguments);}
            gtag('consent', 'default', {'analytics_storage': 'denied'});
        </script>
    </head><body></body></html>";
    let obs = DocumentObservations::from_html(html);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let result = analyse_with_document(&snap, Some(&obs));
    let wiring: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == RULE_CONSENT_WIRING)
        .collect();
    assert_eq!(wiring.len(), 1, "findings: {:?}", result.findings);
    assert_eq!(wiring[0].severity, Severity::Info);
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_ANALYTICS_WITHOUT_CONSENT)
    );
}

#[test]
fn analytics_without_consent_wiring_flagged_at_source_level() {
    let mut snap = snapshot_with_headers("https://example.com/", vec![]);
    let html = r#"<html><head>
        <script src="https://www.googletagmanager.com/gtm.js?id=GTM-1"></script>
    </head><body></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let result = analyse_with_document(&snap, Some(&obs));
    let flagged: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == RULE_ANALYTICS_WITHOUT_CONSENT)
        .collect();
    assert_eq!(flagged.len(), 1, "findings: {:?}", result.findings);
    assert_eq!(flagged[0].severity, Severity::Low);
    assert_eq!(flagged[0].confidence, Confidence::Low);
    assert!(flagged[0].summary.contains("source-level absence"));
}

#[test]
fn analytics_with_cmp_signature_passes() {
    let mut snap = snapshot_with_headers("https://example.com/", vec![]);
    let html = r#"<html><head>
        <script src="https://www.googletagmanager.com/gtm.js?id=GTM-1"></script>
        <script src="https://consent.cookiebot.com/uc.js"></script>
    </head><body></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = html.to_owned();
        data.body_bytes = html.len();
    }
    let result = analyse_with_document(&snap, Some(&obs));
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_ANALYTICS_WITHOUT_CONSENT)
    );
    let passed = result
        .checks
        .iter()
        .filter(|c| matches!(c, CheckStatus::Passed { rule_id, .. } if rule_id.as_str() == RULE_ANALYTICS_WITHOUT_CONSENT))
        .count();
    assert_eq!(passed, 1);
}

#[test]
fn consent_rules_skipped_without_document() {
    let snap = snapshot_with_headers("https://example.com/", vec![]);
    let result = analyse_with_document(&snap, None);
    for rule in [RULE_CONSENT_WIRING, RULE_ANALYTICS_WITHOUT_CONSENT] {
        assert!(
            result.checks.iter().any(
                |c| matches!(c, CheckStatus::Skipped { rule_id, .. } if rule_id.as_str() == rule)
            ),
            "expected skipped check for {rule}"
        );
    }
}

#[test]
fn site_integrity_ua_divergence_respects_honesty_contract() {
    let skipped = snapshot_with_headers("https://example.com/", vec![]);
    let res_skipped = analyse(&skipped);
    assert!(res_skipped.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Skipped { rule_id, .. } if rule_id.as_str() == RULE_UA_CLOAKING_INDICATOR
    )));

    let mut divergent = snapshot_with_headers("https://example.com/", vec![]);
    divergent.user_agent_comparisons = CollectorOutcome::Captured {
        data: vec![crate::domain::UserAgentComparison {
            profile: crate::domain::UserAgentProfile::SearchCrawler,
            status_code: Some(200),
            body_bytes: 512,
            main_simhash: Some(42),
            blocked_or_refused: false,
            cloaking_suspected: true,
        }],
    };
    let res_div = analyse(&divergent);
    let finding = res_div
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_UA_CLOAKING_INDICATOR)
        .expect("expected UA divergence finding");
    assert!(finding.summary.contains("not proof of intent"));
    assert!(!finding.summary.to_ascii_lowercase().contains("compromised"));

    let mut partial_clean = snapshot_with_headers("https://example.com/", vec![]);
    partial_clean.user_agent_comparisons = CollectorOutcome::Partial {
        data: vec![
            crate::domain::UserAgentComparison {
                profile: crate::domain::UserAgentProfile::DesktopBrowser,
                status_code: Some(200),
                body_bytes: 512,
                main_simhash: Some(42),
                blocked_or_refused: false,
                cloaking_suspected: false,
            },
            crate::domain::UserAgentComparison {
                profile: crate::domain::UserAgentProfile::SearchCrawler,
                status_code: None,
                body_bytes: 0,
                main_simhash: None,
                blocked_or_refused: false,
                cloaking_suspected: false,
            },
        ],
        warnings: vec!["1 of 2 user-agent profiles were not captured".to_owned()],
    };
    let res_partial = analyse(&partial_clean);
    assert!(res_partial.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Unavailable { rule_id, reason, .. }
            if rule_id.as_str() == RULE_UA_CLOAKING_INDICATOR
                && reason.contains("1 of 2 user-agent profiles")
    )));
    assert!(!res_partial.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Passed { rule_id, .. } if rule_id.as_str() == RULE_UA_CLOAKING_INDICATOR
    )));
}

#[test]
fn site_integrity_inline_indicators_matches_passive_signals_only() {
    let mut clean = snapshot_with_headers(
        "https://example.com/",
        vec![("content-type", "text/html; charset=utf-8")],
    );
    if let CollectorOutcome::Captured { data } = &mut clean.http {
        data.body_text = "<html><body><h1>Hello</h1><iframe src=\"/embed\" width=\"400\" height=\"200\"></iframe></body></html>".to_owned();
        data.body_bytes = data.body_text.len();
    }
    let clean_res = analyse(&clean);
    assert!(clean_res.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Passed { rule_id, .. } if rule_id.as_str() == RULE_INLINE_INJECTION_INDICATORS
    )));

    let mut flagged = snapshot_with_headers(
        "https://example.com/",
        vec![("content-type", "text/html; charset=utf-8")],
    );
    if let CollectorOutcome::Captured { data } = &mut flagged.http {
        data.body_text = r#"<html><head>
            <meta http-equiv="refresh" content="0;url=https://other.example/land">
        </head><body>
            <iframe src="https://evil.example/x" style="display: none"></iframe>
            <script>eval(atob("YWxlcnQoMSk="));</script>
        </body></html>"#
            .to_owned();
        data.body_bytes = data.body_text.len();
    }
    let flagged_res = analyse(&flagged);
    let finding = flagged_res
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_INLINE_INJECTION_INDICATORS)
        .expect("expected inline indicator finding");
    assert_eq!(finding.confidence, Confidence::Medium);
    assert!(finding.summary.contains("obfuscated_inline_eval_decode"));
    assert!(finding.summary.contains("hidden_or_zero_size_iframe"));
    assert!(finding.summary.contains("cross_origin_meta_refresh"));
    assert!(!finding.title.to_ascii_lowercase().contains("compromised"));
}

#[test]
fn testssl_outcome_maps_skipped_failed_passed_and_findings() {
    use crate::adapters::testssl::{TestsslEvidence, TestsslFinding};

    let mut findings = Vec::new();
    let mut checks = Vec::new();
    analyse_testssl_outcome(
        &CollectorOutcome::Skipped {
            reason: "testssl.sh missing".to_owned(),
        },
        &mut findings,
        &mut checks,
    );
    assert_eq!(findings.len(), 0);
    assert!(matches!(checks[0], CheckStatus::Skipped { .. }));

    checks.clear();
    analyse_testssl_outcome(
        &CollectorOutcome::Failed {
            error: "timeout".to_owned(),
        },
        &mut findings,
        &mut checks,
    );
    assert_eq!(findings.len(), 0);
    assert!(matches!(checks[0], CheckStatus::Unavailable { .. }));

    checks.clear();
    analyse_testssl_outcome(
        &CollectorOutcome::Captured {
            data: TestsslEvidence {
                target: "example.com:443".to_owned(),
                weak_protocols: Vec::new(),
                findings: Vec::new(),
                truncated: false,
            },
        },
        &mut findings,
        &mut checks,
    );
    assert_eq!(findings.len(), 0);
    assert!(matches!(checks[0], CheckStatus::Passed { .. }));

    checks.clear();
    analyse_testssl_outcome(
        &CollectorOutcome::Captured {
            data: TestsslEvidence {
                target: "example.com:443".to_owned(),
                weak_protocols: vec!["TLS1_1".to_owned()],
                findings: vec![TestsslFinding {
                    id: "TLS1_1".to_owned(),
                    severity: "HIGH".to_owned(),
                    finding: "offered (deprecated)".to_owned(),
                }],
                truncated: false,
            },
        },
        &mut findings,
        &mut checks,
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id.as_str(), RULE_TESTSSL_TLS_HYGIENE);
    assert_eq!(findings[0].severity, Severity::High);
    assert!(matches!(checks[0], CheckStatus::Failed { .. }));
}

#[test]
fn integrity_indicators_ignore_case_and_same_origin_refresh() {
    let mut snap = snapshot_with_headers(
        "https://example.com/",
        vec![("content-type", "text/html; charset=utf-8")],
    );
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_text = r#"<html><head>
            <meta http-equiv="Refresh" content="5; URL=https://example.com/next">
        </head><body>
            <iframe src="/pixel" width="0" height="0"></iframe>
            <script>EVAL(ATOB("x"));</script>
        </body></html>"#
            .to_owned();
        data.body_bytes = data.body_text.len();
    }
    let res = analyse(&snap);
    let finding = res
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_INLINE_INJECTION_INDICATORS)
        .expect("expected inline indicator finding");
    assert!(finding.summary.contains("obfuscated_inline_eval_decode"));
    assert!(finding.summary.contains("hidden_or_zero_size_iframe"));
    assert!(!finding.summary.contains("cross_origin_meta_refresh"));
}

#[test]
fn redacting_cookie_values_does_not_change_cookie_findings() {
    let raw_snap = snapshot_with_headers(
        "https://example.com/",
        vec![(
            "set-cookie",
            "session_id=SUPER_SECRET_COOKIE_VALUE; Path=/; SameSite=None",
        )],
    );
    let mut redacted_snap = raw_snap.clone();
    if let crate::domain::CollectorOutcome::Captured { data } = &mut redacted_snap.http {
        for header in &mut data.headers {
            if header.name == "set-cookie" {
                header.value = crate::domain::redact_set_cookie_value(&header.value);
            }
        }
    }
    let raw_rules: Vec<String> = crate::analysis::run_all(&raw_snap)
        .analysers
        .into_iter()
        .flat_map(|a| a.findings)
        .map(|f| f.rule_id.as_str().to_owned())
        .collect();
    let redacted_rules: Vec<String> = crate::analysis::run_all(&redacted_snap)
        .analysers
        .into_iter()
        .flat_map(|a| a.findings)
        .map(|f| f.rule_id.as_str().to_owned())
        .collect();
    assert!(
        raw_rules
            .iter()
            .any(|rule| rule.contains("cookie") || rule.contains("samesite")),
        "expected cookie findings to be produced, got {raw_rules:?}"
    );
    assert_eq!(raw_rules, redacted_rules);
}

#[test]
fn persisted_report_and_snapshot_never_serialise_cookie_body_or_url_secrets() {
    let mut snap = snapshot_with_headers(
        "https://example.com/invoice?token=URL_TOKEN_SECRET&view=full#access_token=FRAGMENT_SECRET",
        vec![(
            "set-cookie",
            "session_id=COOKIE_VALUE_SECRET; Path=/; HttpOnly",
        )],
    );
    if let crate::domain::CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_bytes = 4096;
        data.body_text =
            "<html><body><p>Ordinary page paragraph content</p></body></html>".to_owned();
    }
    let mut report = crate::analysis::run_all(&snap);
    crate::analysis::excerpt::enrich_evidence_excerpts(&snap, &mut report.analysers);

    for json in [
        serde_json::to_string(&report).expect("serialise report"),
        serde_json::to_string(&snap).expect("serialise snapshot"),
    ] {
        for secret in ["COOKIE_VALUE_SECRET", "URL_TOKEN_SECRET", "FRAGMENT_SECRET"] {
            if let Some(pos) = json.find(secret) {
                let start = json[..pos]
                    .char_indices()
                    .rev()
                    .nth(110)
                    .map_or(0, |(i, _)| i);
                let end = (pos + secret.len() + 80).min(json.len());
                panic!(
                    "persisted JSON leaked `{secret}` near: {}",
                    &json[start..end]
                );
            }
        }
        assert!(
            !json.contains("body_text"),
            "persisted JSON still contains body_text"
        );
    }

    let roundtrip: crate::domain::EvidenceSnapshot =
        serde_json::from_str(&serde_json::to_string(&snap).unwrap()).expect("roundtrip snapshot");
    let err = crate::analysis::require_complete_html(&roundtrip).unwrap_err();
    assert!(matches!(
        err,
        crate::analysis::SourceUnavailable::BodyNotRetained
    ));

    let mut enriched = report.analysers;
    let mut found_redacted_cookie_excerpt = false;
    for analyser in &mut enriched {
        for finding in &mut analyser.findings {
            for reference in &mut finding.evidence_refs {
                if reference.source == crate::domain::EvidenceSource::HttpHeaders {
                    reference.detail = "set-cookie".to_owned();
                    reference.excerpt = None;
                }
            }
        }
    }
    crate::analysis::excerpt::enrich_evidence_excerpts(&snap, &mut enriched);
    for analyser in &enriched {
        for finding in &analyser.findings {
            for reference in &finding.evidence_refs {
                if reference.source == crate::domain::EvidenceSource::HttpHeaders
                    && let Some(excerpt) = &reference.excerpt
                    && excerpt.snippet.contains("set-cookie")
                {
                    assert!(
                        excerpt.snippet.contains("<redacted>"),
                        "{}",
                        excerpt.snippet
                    );
                    assert!(!excerpt.snippet.contains("COOKIE_VALUE_SECRET"));
                    found_redacted_cookie_excerpt = true;
                }
            }
        }
    }
    assert!(
        found_redacted_cookie_excerpt,
        "expected a set-cookie excerpt to be produced"
    );
}

#[test]
fn testssl_unavailable_collector_maps_to_unavailable_check_not_skipped() {
    let mut findings = Vec::new();
    let mut checks = Vec::new();
    analyse_testssl_outcome(
        &CollectorOutcome::Unavailable {
            reason: "testssl.sh binary not installed".to_owned(),
        },
        &mut findings,
        &mut checks,
    );
    assert_eq!(findings.len(), 0);
    assert!(matches!(
        checks.as_slice(),
        [CheckStatus::Unavailable { .. }]
    ));
}

#[test]
fn checks_hsts_preload_eligibility_honestly() {
    let missing = snapshot_with_headers(
        "https://example.com/",
        vec![("strict-transport-security", "max-age=31536000")],
    );
    let res = analyse(&missing);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_HSTS_PRELOAD)
    );

    let full = snapshot_with_headers(
        "https://example.com/",
        vec![(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains; preload",
        )],
    );
    let full_res = analyse(&full);
    assert!(
        !full_res
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_HSTS_PRELOAD)
    );

    let absent = snapshot_with_headers("https://example.com/", vec![]);
    let absent_res = analyse(&absent);
    assert!(absent_res.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Skipped { rule_id, .. } if rule_id.as_str() == RULE_HSTS_PRELOAD
    )));
}
