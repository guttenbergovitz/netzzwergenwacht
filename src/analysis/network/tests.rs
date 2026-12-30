use super::*;
use crate::domain::{
    AuditTarget, CollectorOutcome, HttpEvidence, Measurement, MeasurementUnit, RedirectHop,
    TargetPolicy,
};

fn external_links_outcome(
    checks: Vec<crate::domain::ExternalLinkCheck>,
) -> CollectorOutcome<crate::domain::ExternalLinksEvidence> {
    CollectorOutcome::Captured {
        data: crate::domain::ExternalLinksEvidence {
            origin_host: "example.com".to_owned(),
            offered: checks.len(),
            checks,
            refused_untrusted: 0,
            checks_truncated: false,
        },
    }
}

fn external_check(
    url: &str,
    status: crate::domain::ExternalLinkStatus,
) -> crate::domain::ExternalLinkCheck {
    crate::domain::ExternalLinkCheck {
        url: url.to_owned(),
        status,
        status_code: None,
        detail: None,
    }
}

#[test]
fn external_reachability_skipped_when_not_collected() {
    let snap = make_snapshot(200, 0);
    let result = analyse(&snap);
    let check = result
        .checks
        .iter()
        .find(|c| matches!(c, CheckStatus::Skipped { rule_id, .. } if rule_id.as_str() == RULE_EXTERNAL_REACHABILITY));
    assert!(
        check.is_some(),
        "expected skipped reachability check, got: {:?}",
        result.checks
    );
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_EXTERNAL_REACHABILITY)
    );
}

#[test]
fn external_reachability_groups_failing_links_into_one_finding() {
    let mut snap = make_snapshot(200, 0);
    snap.external_links = external_links_outcome(vec![
        external_check(
            "https://a.example/x",
            crate::domain::ExternalLinkStatus::Success,
        ),
        external_check(
            "https://b.example/y",
            crate::domain::ExternalLinkStatus::ClientError,
        ),
        external_check(
            "https://c.example/z",
            crate::domain::ExternalLinkStatus::Timeout,
        ),
    ]);
    let result = analyse(&snap);
    let findings: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == RULE_EXTERNAL_REACHABILITY)
        .collect();
    assert_eq!(findings.len(), 1, "findings: {:?}", result.findings);
    assert_eq!(findings[0].severity, Severity::Low);
    assert!(findings[0].summary.contains("failed when observed"));
    assert!(findings[0].summary.contains("2 of 3"));
    assert!(
        result
            .checks
            .iter()
            .any(|c| matches!(c, CheckStatus::Failed { rule_id, .. } if rule_id.as_str() == RULE_EXTERNAL_REACHABILITY))
    );
}

#[test]
fn external_reachability_passes_when_all_links_succeed() {
    let mut snap = make_snapshot(200, 0);
    snap.external_links = external_links_outcome(vec![
        external_check(
            "https://a.example/x",
            crate::domain::ExternalLinkStatus::Success,
        ),
        external_check(
            "https://b.example/y",
            crate::domain::ExternalLinkStatus::Redirect,
        ),
    ]);
    let result = analyse(&snap);
    assert!(
        !result
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_EXTERNAL_REACHABILITY)
    );
    assert!(
        result
            .checks
            .iter()
            .any(|c| matches!(c, CheckStatus::Passed { rule_id, .. } if rule_id.as_str() == RULE_EXTERNAL_REACHABILITY))
    );
}

fn make_snapshot(status_code: u16, hops: usize) -> EvidenceSnapshot {
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let redirect_chain = (0..hops)
        .map(|i| RedirectHop {
            from_url: format!("https://example.com/{i}"),
            status_code: 301,
            to_url: format!("https://example.com/{}", i + 1),
        })
        .collect();

    EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code,
                redirect_chain,
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 10,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 0,
                body_truncated: false,
                body_text: String::new(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

#[test]
fn flags_5xx_and_long_redirects() {
    let result = analyse(&make_snapshot(503, 3));
    assert_eq!(result.findings.len(), 2);
    assert_eq!(result.findings[0].severity, Severity::Critical);
    assert_eq!(result.findings[1].severity, Severity::Low);
}

#[test]
fn skips_when_http_failed() {
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snapshot = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Failed {
            error: "timeout".to_owned(),
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let result = analyse(&snapshot);
    assert_eq!(result.findings.len(), 0);
    assert!(
        result
            .checks
            .iter()
            .all(|c| matches!(c, CheckStatus::Skipped { .. }))
    );
}

#[test]
fn flags_redirect_loop_soft_error_and_link_hygiene() {
    let mut snap = make_snapshot(200, 0);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.redirect_chain = vec![
            RedirectHop {
                from_url: "https://example.com/a".to_owned(),
                status_code: 301,
                to_url: "https://example.com/b".to_owned(),
            },
            RedirectHop {
                from_url: "https://example.com/b".to_owned(),
                status_code: 302,
                to_url: "https://example.com/a".to_owned(),
            },
        ];
    }
    let html = r#"<html><head><title>404 Page Not Found</title></head><body>
        <a href="javascript:void(0)">Click</a>
        <a href="https://external.example.org/" target="_blank">Ext</a>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let result = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_REDIRECT_LOOP));
    assert!(ids.contains(&RULE_LINK_HYGIENE));
    assert!(
        !ids.contains(&RULE_SOFT_ERROR),
        "substring title '404 Page Not Found' without baseline must not false-positive"
    );
}

#[test]
fn detects_soft_404_only_with_confirmed_random_url_baseline() {
    let error_template = "<html><head><title>Not Found</title></head><body><main><p>We could not find the requested resource on this server. Please check the web address or return to the main application portal for navigation and support information across all available services.</p></main></body></html>";
    let mut snap = make_snapshot(200, 0);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.body_bytes = error_template.len();
        data.body_text = error_template.to_owned();
    }
    let obs = DocumentObservations::from_html(error_template);
    let simhash = crate::analysis::graph::compute_text_simhash(&obs.main_content_text);

    // 1. Substring-only without baseline does not trigger.
    let without_baseline = analyse_with_document(&snap, Some(&obs));
    assert!(
        !without_baseline
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_SOFT_ERROR)
    );

    // 2. Confirmed random-URL baseline matching the template triggers soft-404.
    let confirmed_baseline = Soft404Baseline {
        probe_url: "https://example.com/__nzw-soft404-probe-9f4c2a7e1b".to_owned(),
        probe_status: 200,
        probe_simhash: simhash,
        probe_body_bytes: error_template.len(),
        confirmation_url: Some("https://example.com/__nzw-soft404-confirm-3e8d1b5a4c".to_owned()),
        confirmation_status: Some(200),
        confirmation_simhash: simhash,
    };
    let with_baseline = analyse_with_baseline(&snap, Some(&obs), Some(&confirmed_baseline));
    assert!(
        with_baseline
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_SOFT_ERROR)
    );

    // 3. Unconfirmed baseline (e.g. confirmation returned 404) does not trigger AND must be
    // reported as Unavailable, never Passed.
    let mut unconfirmed = confirmed_baseline;
    unconfirmed.confirmation_status = Some(404);
    let res_unconfirmed = analyse_with_baseline(&snap, Some(&obs), Some(&unconfirmed));
    assert!(
        !res_unconfirmed
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_SOFT_ERROR)
    );
    assert!(res_unconfirmed.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_SOFT_ERROR
    )));

    // 4. Random probe genuinely returning 404 confirms non-catch-all origin -> Passed.
    let not_found_baseline = Soft404Baseline {
        probe_url: "https://example.com/__nzw-soft404-probe-9f4c2a7e1b".to_owned(),
        probe_status: 404,
        probe_simhash: None,
        probe_body_bytes: 0,
        confirmation_url: None,
        confirmation_status: None,
        confirmation_simhash: None,
    };
    let res_clean_origin = analyse_with_baseline(&snap, Some(&obs), Some(&not_found_baseline));
    assert!(res_clean_origin.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Passed { rule_id, .. } if rule_id.as_str() == RULE_SOFT_ERROR
    )));
}

#[test]
fn flags_url_uppercase_query_hygiene_and_deep_path() {
    let mut snap = make_snapshot(200, 0);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.final_url = "https://example.com/a/b/c/d/e/MyPage?utm_source=x&a=1&b=2&c=3".to_owned();
    }
    let result = analyse(&snap);
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_URL_UPPERCASE));
    assert!(ids.contains(&RULE_URL_QUERY_HYGIENE));
    assert!(ids.contains(&RULE_URL_DEEP_PATH));
}

#[test]
fn flags_https_downgrade_cross_origin_malformed_etag_and_rate_limiting() {
    let mut snap = make_snapshot(429, 0);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.final_url = "http://other.example.net/".to_owned();
        data.redirect_chain = vec![RedirectHop {
            from_url: "https://example.com/".to_owned(),
            status_code: 302,
            to_url: "http://other.example.net/".to_owned(),
        }];
        data.headers = vec![
            crate::domain::HttpHeader {
                name: "etag".to_owned(),
                value: "unquoted-tag".to_owned(),
            },
            crate::domain::HttpHeader {
                name: "retry-after".to_owned(),
                value: "30".to_owned(),
            },
        ];
    }
    let result = analyse(&snap);
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_REDIRECT_HTTPS_DOWNGRADE));
    assert!(ids.contains(&RULE_REDIRECT_CROSS_ORIGIN));
    assert!(ids.contains(&RULE_ETAG_VALIDATION));
    assert!(ids.contains(&RULE_RATE_LIMITING));
}

#[test]
fn flags_content_type_mismatch_invalid_content_length_and_range_header() {
    let mut snap = make_snapshot(200, 0);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.headers = vec![
            crate::domain::HttpHeader {
                name: "content-type".to_owned(),
                value: "text/plain".to_owned(),
            },
            crate::domain::HttpHeader {
                name: "content-length".to_owned(),
                value: "9999".to_owned(),
            },
            crate::domain::HttpHeader {
                name: "accept-ranges".to_owned(),
                value: "kilobytes".to_owned(),
            },
        ];
    }
    let obs = DocumentObservations::from_html("<html><body><p>Hi</p></body></html>");
    let result = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_CONTENT_TYPE_MISMATCH));
    assert!(ids.contains(&RULE_INVALID_CONTENT_LENGTH));
    assert!(ids.contains(&RULE_RANGE_REQUEST_SUPPORT));
}

#[test]
fn flags_charset_mismatch_invalid_content_encoding_and_intermediary_error() {
    let mut snap = make_snapshot(502, 0);
    if let CollectorOutcome::Captured { data } = &mut snap.http {
        data.headers = vec![
            crate::domain::HttpHeader {
                name: "content-type".to_owned(),
                value: "text/html; charset=iso-8859-1".to_owned(),
            },
            crate::domain::HttpHeader {
                name: "content-encoding".to_owned(),
                value: "gzip, unknown-codec".to_owned(),
            },
            crate::domain::HttpHeader {
                name: "cf-ray".to_owned(),
                value: "8abc123-FRA".to_owned(),
            },
        ];
    }
    let obs = DocumentObservations::from_html(
        r#"<!doctype html><html><head><meta charset="utf-8"></head><body><p>Err</p></body></html>"#,
    );
    let result = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_CHARSET_MISMATCH));
    assert!(ids.contains(&RULE_INVALID_CONTENT_ENCODING));
    assert!(ids.contains(&RULE_INTERMEDIARY_ERROR));
}
