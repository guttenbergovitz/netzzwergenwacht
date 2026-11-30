use super::*;
use crate::domain::{
    AuditTarget, BrowserEvidence, ConsoleErrorEvent, FailedNetworkRequest, TargetPolicy,
};

fn base_snapshot(browser: CollectorOutcome<BrowserEvidence>) -> EvidenceSnapshot {
    EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::default(),
        tls: CollectorOutcome::default(),
        browser,
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

#[test]
fn skips_when_browser_evidence_missing() {
    let snap = base_snapshot(CollectorOutcome::Skipped {
        reason: "browser adapter not enabled".to_owned(),
    });
    let res = analyse(&snap);
    assert_eq!(res.dwarf_id, DwarfId::Browser);
    assert_eq!(res.findings.len(), 0);
    assert_eq!(res.checks.len(), ALL_RULES.len());
    assert!(
        res.checks
            .iter()
            .all(|c| matches!(c, CheckStatus::Skipped { .. }))
    );
}

#[test]
fn passes_when_browser_runtime_is_clean() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            browser_version: Some("Chromium 130".to_owned()),
            console_errors: Vec::new(),
            failed_requests: Vec::new(),
            viewports: Vec::new(),
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    assert_eq!(res.findings.len(), 0);
    assert_eq!(res.checks.len(), ALL_RULES.len());
    assert!(
        res.checks
            .iter()
            .all(|c| matches!(c, CheckStatus::Passed { .. } | CheckStatus::Skipped { .. }))
    );
}

#[test]
fn emits_findings_for_console_and_network_failures() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            browser_version: None,
            console_errors: vec![ConsoleErrorEvent {
                level: "error".to_owned(),
                text: "Uncaught ReferenceError: app is not defined".to_owned(),
                ..ConsoleErrorEvent::default()
            }],
            failed_requests: vec![FailedNetworkRequest {
                url: "https://example.com/app.js".to_owned(),
                error_text: "net::ERR_ABORTED".to_owned(),
                status_code: Some(500),
            }],
            viewports: Vec::new(),
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    assert_eq!(res.findings.len(), 2);
    assert!(res.findings.iter().all(|f| !f.evidence_refs.is_empty()));
    assert_eq!(res.findings[1].severity, Severity::High);
}

#[test]
fn flags_api_failures_hydration_errors_and_csr_divergence() {
    let obs = DocumentObservations::from_html("<html><body><div id='root'></div></body></html>");
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            failed_requests: vec![FailedNetworkRequest {
                url: "https://example.com/api/products".to_owned(),
                error_text: "HTTP 500".to_owned(),
                status_code: Some(500),
            }],
            hydration_errors: vec![
                "Hydration failed because the initial UI did not match".to_owned(),
            ],
            rendered_word_count: Some(250),
            ..BrowserEvidence::default()
        },
    });
    let res = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_API_FAILURES));
    assert!(ids.contains(&RULE_HYDRATION_ERRORS));
    assert!(ids.contains(&RULE_SOURCE_RENDERED_DIVERGENCE));
}

#[test]
fn flags_analytics_bloat_and_excessive_subresources() {
    let mut requests: Vec<crate::domain::ResourceTimingObs> = [
        "https://www.googletagmanager.com/gtm.js",
        "https://www.google-analytics.com/analytics.js",
        "https://connect.facebook.net/en_US/fbevents.js",
    ]
    .into_iter()
    .map(|u| crate::domain::ResourceTimingObs {
        url: u.to_owned(),
        resource_type: "script".to_owned(),
        transfer_size: Some(512),
        ..crate::domain::ResourceTimingObs::default()
    })
    .collect();
    for i in 0..80 {
        requests.push(crate::domain::ResourceTimingObs {
            url: format!("https://example.com/chunk-{i}.js"),
            resource_type: "script".to_owned(),
            transfer_size: Some(256),
            ..crate::domain::ResourceTimingObs::default()
        });
    }
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            resources: requests,
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_ANALYTICS_BLOAT));
    assert!(ids.contains(&RULE_EXCESSIVE_SUBRESOURCES));
}

#[test]
fn flags_uncaught_exceptions_rejections_csp_and_cors_blocks() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            console_errors: vec![
                ConsoleErrorEvent {
                    level: "exception".to_owned(),
                    text: "TypeError: Cannot read properties of null".to_owned(),
                    error_kind: Some("uncaught_exception".to_owned()),
                    source_url: Some("https://example.com/app.js".to_owned()),
                    line_number: Some(42),
                },
                ConsoleErrorEvent {
                    level: "exception".to_owned(),
                    text: "Uncaught (in promise) Error: boom".to_owned(),
                    error_kind: Some("unhandled_rejection".to_owned()),
                    ..ConsoleErrorEvent::default()
                },
                ConsoleErrorEvent {
                    level: "error".to_owned(),
                    text: "CSP violation (script-src): blocked https://evil.test/x.js".to_owned(),
                    error_kind: Some("csp_violation".to_owned()),
                    ..ConsoleErrorEvent::default()
                },
            ],
            failed_requests: vec![FailedNetworkRequest {
                url: "https://api.other.test/data".to_owned(),
                error_text: "Blocked by CORS policy: No Access-Control-Allow-Origin".to_owned(),
                status_code: None,
            }],
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_UNCAUGHT_EXCEPTION));
    assert!(ids.contains(&RULE_UNHANDLED_REJECTION));
    assert!(ids.contains(&RULE_CSP_VIOLATION));
    assert!(ids.contains(&RULE_CORS_BLOCK));
}

#[test]
fn flags_mixed_content_third_party_failures_and_redirected_subresources() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            resources: vec![
                crate::domain::ResourceTimingObs {
                    url: "http://insecure.example.org/script.js".to_owned(),
                    resource_type: "script".to_owned(),
                    status_code: Some(200),
                    ..crate::domain::ResourceTimingObs::default()
                },
                crate::domain::ResourceTimingObs {
                    url: "https://cdn.example.net/bundle.js".to_owned(),
                    resource_type: "script".to_owned(),
                    status_code: Some(302),
                    ..crate::domain::ResourceTimingObs::default()
                },
            ],
            failed_requests: vec![FailedNetworkRequest {
                url: "https://analytics.thirdparty.test/collect".to_owned(),
                error_text: "net::ERR_CONNECTION_TIMED_OUT".to_owned(),
                status_code: Some(504),
            }],
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_MIXED_CONTENT_LOADED));
    assert!(ids.contains(&RULE_THIRD_PARTY_FAILURES));
    assert!(ids.contains(&RULE_REDIRECTED_SUBRESOURCES));
}

#[test]
fn flags_client_error_fallback_and_stuck_loading_state() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            rendered_word_count: Some(8),
            visible_busy_indicators: Some(1),
            rendered_error_marker: Some(
                "Application error: a client-side exception has occurred".to_owned(),
            ),
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_CLIENT_ERROR_FALLBACK));
    assert!(ids.contains(&RULE_STUCK_LOADING_STATE));
}

#[test]
fn flags_occluded_primary_controls() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            occluded_primary_controls: Some(vec![
                "button \"Buy now\" covered by div#promo-overlay".to_owned(),
            ]),
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_OCCLUDED_PRIMARY_CONTROLS));
}

#[test]
fn flags_scroll_locked_page() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            scroll_locked: Some(true),
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_SCROLL_LOCKED));
}

#[test]
fn flags_dead_cta_links() {
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/".to_owned(),
            dead_cta_links: Some(vec!["a [Buy now] href=#".to_owned()]),
            ..BrowserEvidence::default()
        },
    });
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_DEAD_CTA_LINKS));
}

#[test]
fn flags_content_without_js_and_rendered_signal_mismatch() {
    let html = r#"<html><head>
        <title>Source Title</title>
        <link rel="canonical" href="https://example.com/a">
        <meta name="robots" content="index,follow">
    </head><body><div id="app"></div></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let snap = base_snapshot(CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.com/a".to_owned(),
            rendered_word_count: Some(220),
            rendered_signals: Some(Box::new(crate::domain::RenderedSeoSignals {
                title: Some("Hydrated Title".to_owned()),
                h1: Some("Client H1".to_owned()),
                canonical_url: Some("https://example.com/b".to_owned()),
                meta_robots: Some("noindex,nofollow".to_owned()),
            })),
            ..BrowserEvidence::default()
        },
    });
    let res = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_AX_CONTENT_WITHOUT_JS));
    assert!(ids.contains(&RULE_RENDERED_SIGNAL_MISMATCH));
}
