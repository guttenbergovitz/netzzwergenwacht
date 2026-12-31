use super::coverage::disjoint_used_bytes;
use super::*;
use crate::domain::HttpEvidence;

use crate::domain::{AuditTarget, CollectorOutcome, HttpHeader, MeasurementUnit, TargetPolicy};

#[test]
fn flags_slow_http_exchange_and_reports_cwv_unavailable() {
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "cache-control".to_owned(),
                    value: "max-age=60".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 3_500,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 256,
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
    };

    let result = analyse(&snap);
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_EXCHANGE_DURATION && f.severity == Severity::High)
    );
    assert!(result.checks.iter().any(|c| {
        matches!(c, CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_CORE_WEB_VITALS)
    }));
}

#[test]
fn flags_slow_lcp_and_high_cls_from_lighthouse() {
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "cache-control".to_owned(),
                    value: "max-age=60".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 150,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 256,
                body_truncated: false,
                body_text: String::new(),
            },
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::Captured {
            data: LighthouseMetrics {
                lighthouse_version: "12.0.0".to_owned(),
                lcp_ms: Measurement::Measured {
                    value: 4_200,
                    unit: MeasurementUnit::Milliseconds,
                },
                cls_milli: Measurement::Measured {
                    value: 180,
                    unit: MeasurementUnit::Count,
                },
                fcp_ms: Measurement::Measured {
                    value: 1_100,
                    unit: MeasurementUnit::Milliseconds,
                },
                tbt_ms: Measurement::Measured {
                    value: 120,
                    unit: MeasurementUnit::Milliseconds,
                },
                performance_score: Some(62),
                provenance: None,
            },
        },
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };

    let result = analyse(&snap);
    let cwv_finding = result
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_CORE_WEB_VITALS)
        .unwrap();
    assert_eq!(cwv_finding.severity, Severity::High);
    assert_eq!(cwv_finding.evidence_refs.len(), 2);
}

#[test]
fn cwv_with_unmeasured_lcp_or_cls_never_reports_passed() {
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 100,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 128,
                body_truncated: false,
                body_text: String::new(),
            },
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::Captured {
            data: LighthouseMetrics {
                lighthouse_version: "12.0.0".to_owned(),
                lcp_ms: Measurement::Measured {
                    value: 1_200,
                    unit: MeasurementUnit::Milliseconds,
                },
                cls_milli: Measurement::Unavailable {
                    reason: "CLS absent".to_owned(),
                },
                fcp_ms: Measurement::Unavailable {
                    reason: "FCP absent".to_owned(),
                },
                tbt_ms: Measurement::Unavailable {
                    reason: "TBT absent".to_owned(),
                },
                performance_score: None,
                provenance: None,
            },
        },
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };

    let result = analyse(&snap);
    assert!(result.checks.iter().any(|c| {
        matches!(c, CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_CORE_WEB_VITALS)
    }));
}

#[test]
fn flags_render_blocking_and_excessive_third_party_scripts() {
    let html = r#"<html><head>
        <script src="https://cdn1.example.org/a.js"></script>
        <script src="https://cdn2.example.org/b.js"></script>
        <script src="https://cdn3.example.org/c.js"></script>
        <script src="https://cdn4.example.org/d.js" defer></script>
        <script src="https://cdn5.example.org/e.js" async></script>
    </head><body></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 50,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: html.len(),
                body_truncated: false,
                body_text: html.to_owned(),
            },
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let result = analyse_with_document(&snap, Some(&obs));
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_RENDER_BLOCKING_SCRIPTS)
    );
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_THIRD_PARTY_SCRIPTS)
    );
}

#[test]
fn flags_duplicate_scripts_blocking_css_preconnect_and_lazy_loading() {
    let html = r#"<html><head>
        <script src="https://cdn1.example.org/a.js" defer></script>
        <script src="https://cdn1.example.org/a.js" defer></script>
        <script src="https://cdn2.example.org/b.js" defer></script>
        <script src="https://cdn3.example.org/c.js" defer></script>
        <link rel="stylesheet" href="/1.css">
        <link rel="stylesheet" href="/2.css">
        <link rel="stylesheet" href="/3.css">
        <link rel="stylesheet" href="/4.css">
    </head><body>
        <img src="/1.png"><img src="/2.png"><img src="/3.png"><img src="/4.png"><img src="/5.png">
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 50,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: html.len(),
                body_truncated: false,
                body_text: html.to_owned(),
            },
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let result = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_DUPLICATE_SCRIPTS));
    assert!(ids.contains(&RULE_RENDER_BLOCKING_CSS));
    assert!(ids.contains(&RULE_PRECONNECT));
    assert!(ids.contains(&RULE_LAZY_LOADING));
}

#[test]
fn flags_runtime_transfer_compression_cache_and_rendered_dom() {
    let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let snap = EvidenceSnapshot {
        target,
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 50,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 256,
                body_truncated: false,
                body_text: String::new(),
            },
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::Captured {
            data: crate::domain::BrowserEvidence {
                final_url: "https://example.com/".to_owned(),
                resources: vec![crate::domain::ResourceTimingObs {
                    url: "https://example.com/app.js".to_owned(),
                    resource_type: "script".to_owned(),
                    mime_type: Some("application/javascript".to_owned()),
                    transfer_size: Some(3 * 1024 * 1024),
                    duration_ms: Some(120),
                    protocol: Some("h2".to_owned()),
                    cache_control: None,
                    content_encoding: None,
                    ..crate::domain::ResourceTimingObs::default()
                }],
                rendered_dom_elements: Some(2_200),
                ..crate::domain::BrowserEvidence::default()
            },
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let result = analyse(&snap);
    let ids: Vec<&str> = result.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_RUNTIME_TRANSFER_WEIGHT));
    assert!(ids.contains(&RULE_RUNTIME_UNCOMPRESSED));
    assert!(ids.contains(&RULE_RUNTIME_UNCACHED));
    assert!(ids.contains(&RULE_RENDERED_DOM_SIZE));
}

#[test]
fn flags_excessive_stylesheets_font_display_and_runtime_third_party() {
    let html = r#"<html><head>
        <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
        <link rel="stylesheet" href="/1.css"><link rel="stylesheet" href="/2.css">
        <link rel="stylesheet" href="/3.css"><link rel="stylesheet" href="/4.css">
        <link rel="stylesheet" href="/5.css">
    </head><body></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let third_party_reqs: Vec<crate::domain::ResourceTimingObs> = (0..10)
        .map(|i| crate::domain::ResourceTimingObs {
            url: format!("https://cdn{i}.thirdparty.test/script.js"),
            resource_type: "script".to_owned(),
            mime_type: None,
            transfer_size: Some(1024),
            duration_ms: None,
            protocol: None,
            cache_control: Some("max-age=3600".to_owned()),
            content_encoding: Some("br".to_owned()),
            ..crate::domain::ResourceTimingObs::default()
        })
        .collect();
    let snap = EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "content-encoding".to_owned(),
                    value: "br".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 100,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 512,
                body_truncated: false,
                body_text: html.to_owned(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::Captured {
            data: crate::domain::BrowserEvidence {
                final_url: "https://example.com/".to_owned(),
                resources: third_party_reqs,
                ..crate::domain::BrowserEvidence::default()
            },
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let res = analyse_with_document(&snap, Some(&obs));
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_EXCESSIVE_STYLESHEETS));
    assert!(ids.contains(&RULE_FONT_DISPLAY_SWAP));
    assert!(ids.contains(&RULE_RUNTIME_THIRD_PARTY_REQUESTS));
}

#[test]
fn flags_unprioritised_hero_image_and_passes_when_hinted_or_preloaded() {
    let dirty_html = r#"<html><body><img src="/logo.png" width="80" height="30"><img src="/hero.jpg" width="1200" height="600"></body></html>"#;
    let dirty_obs = DocumentObservations::from_html(dirty_html);
    assert_eq!(
        dirty_obs.hero_image_hint,
        crate::analysis::document::HeroImageHint::Unprioritised
    );
    let snap = EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: Vec::new(),
                elapsed_ms: Measurement::Measured {
                    value: 50,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 256,
                body_truncated: false,
                body_text: dirty_html.to_owned(),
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
    };
    let res = analyse_with_document(&snap, Some(&dirty_obs));
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_LCP_FETCHPRIORITY)
    );

    let hinted_obs = DocumentObservations::from_html(
        r#"<html><body><img src="/hero.jpg" width="1200" height="600" fetchpriority="high"></body></html>"#,
    );
    assert_eq!(
        hinted_obs.hero_image_hint,
        crate::analysis::document::HeroImageHint::Prioritised
    );
    let hinted_res = analyse_with_document(&snap, Some(&hinted_obs));
    assert!(
        !hinted_res
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_LCP_FETCHPRIORITY)
    );

    let preloaded_obs = DocumentObservations::from_html(
        r#"<html><head><link rel="preload" as="image" href="/hero.jpg"></head><body><img src="/hero.jpg" width="1200" height="600"></body></html>"#,
    );
    assert_eq!(
        preloaded_obs.hero_image_hint,
        crate::analysis::document::HeroImageHint::Prioritised
    );
}

#[test]
fn flags_slow_ttfb_long_tasks_waterfall_redirects_and_zero_max_age() {
    let snap = EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "content-encoding".to_owned(),
                    value: "br".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 100,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 512,
                body_truncated: false,
                body_text: "<html></html>".to_owned(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::Captured {
            data: crate::domain::BrowserEvidence {
                final_url: "https://example.com/".to_owned(),
                resources: vec![crate::domain::ResourceTimingObs {
                    url: "https://example.com/old-bundle.js".to_owned(),
                    resource_type: "script".to_owned(),
                    status_code: Some(302),
                    cache_control: Some("public, max-age=0".to_owned()),
                    ..crate::domain::ResourceTimingObs::default()
                }],
                performance: Some(crate::domain::PerformanceRuntimeObs {
                    ttfb_ms: Some(1_150),
                    long_task_count: Some(2),
                    long_task_total_ms: Some(420),
                    max_long_task_ms: Some(260),
                    ..crate::domain::PerformanceRuntimeObs::default()
                }),
                ..crate::domain::BrowserEvidence::default()
            },
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_LCP_SLOW_TTFB));
    assert!(ids.contains(&RULE_JS_LONG_TASKS));
    assert!(ids.contains(&RULE_WATERFALL_REDIRECTS));
    assert!(ids.contains(&RULE_CACHE_ZERO_MAX_AGE));
}

#[test]
fn flags_runtime_cls_lcp_and_legacy_fonts() {
    let snap = EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "content-encoding".to_owned(),
                    value: "br".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 100,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 512,
                body_truncated: false,
                body_text: "<html></html>".to_owned(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::Captured {
            data: crate::domain::BrowserEvidence {
                final_url: "https://example.com/".to_owned(),
                resources: vec![crate::domain::ResourceTimingObs {
                    url: "https://example.com/fonts/body.ttf".to_owned(),
                    resource_type: "font".to_owned(),
                    ..crate::domain::ResourceTimingObs::default()
                }],
                performance: Some(crate::domain::PerformanceRuntimeObs {
                    lcp_ms: Some(3_100),
                    lcp_element: Some("img#hero".to_owned()),
                    cls_thousandths: Some(180),
                    layout_shift_count: Some(2),
                    ..crate::domain::PerformanceRuntimeObs::default()
                }),
                ..crate::domain::BrowserEvidence::default()
            },
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_RUNTIME_CLS));
    assert!(ids.contains(&RULE_RUNTIME_LCP));
    assert!(ids.contains(&RULE_FONT_LEGACY_FORMAT));
}

#[test]
fn flags_excessive_webfonts_image_weight_and_short_ttl_versioned_assets() {
    let mut resources: Vec<crate::domain::ResourceTimingObs> = (0..7)
        .map(|i| crate::domain::ResourceTimingObs {
            url: format!("https://example.com/fonts/f{i}.woff2"),
            resource_type: "font".to_owned(),
            transfer_size: Some(25_000),
            ..crate::domain::ResourceTimingObs::default()
        })
        .collect();
    resources.push(crate::domain::ResourceTimingObs {
        url: "https://example.com/hero.png".to_owned(),
        resource_type: "image".to_owned(),
        transfer_size: Some(2_000_000),
        ..crate::domain::ResourceTimingObs::default()
    });
    resources.push(crate::domain::ResourceTimingObs {
        url: "https://example.com/app.chunk.js?v=123".to_owned(),
        resource_type: "script".to_owned(),
        cache_control: Some("public, max-age=60".to_owned()),
        ..crate::domain::ResourceTimingObs::default()
    });

    let snap = EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "content-encoding".to_owned(),
                    value: "br".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 100,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 512,
                body_truncated: false,
                body_text: "<html></html>".to_owned(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::Captured {
            data: crate::domain::BrowserEvidence {
                final_url: "https://example.com/".to_owned(),
                resources,
                ..crate::domain::BrowserEvidence::default()
            },
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_EXCESSIVE_WEBFONTS));
    assert!(ids.contains(&RULE_UNBOUNDED_IMAGE_WEIGHT));
    assert!(ids.contains(&RULE_HASHED_ASSET_SHORT_TTL));
}

#[test]
fn flags_unused_js_and_css_cdp_coverage() {
    let mut snap = EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "content-encoding".to_owned(),
                    value: "br".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 100,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 512,
                body_truncated: false,
                body_text: "<html></html>".to_owned(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::Captured {
            data: crate::domain::BrowserEvidence {
                final_url: "https://example.com/".to_owned(),
                coverage: Some(crate::domain::CoverageSummary {
                    js_total_bytes: 200_000,
                    js_used_bytes: 40_000,
                    css_total_bytes: 80_000,
                    css_used_bytes: 10_000,
                    js_scripts_sampled: 4,
                    css_rules_sampled: 300,
                    top_unused_scripts: vec![crate::domain::ResourceCoverageEntry {
                        url: "https://example.com/vendor.js".to_owned(),
                        total_bytes: 150_000,
                        used_bytes: 20_000,
                    }],
                    top_unused_stylesheets: vec![crate::domain::ResourceCoverageEntry {
                        url: "https://example.com/app.css".to_owned(),
                        total_bytes: 80_000,
                        used_bytes: 10_000,
                    }],
                }),
                ..crate::domain::BrowserEvidence::default()
            },
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_JS_UNUSED_COVERAGE));
    assert!(ids.contains(&RULE_CSS_UNUSED_COVERAGE));
    if let CollectorOutcome::Captured { data } = &mut snap.browser {
        data.resources.push(crate::domain::ResourceTimingObs {
            url: "https://example.com/img.png".to_owned(),
            resource_type: "image".to_owned(),
            transfer_size: None,
            ..crate::domain::ResourceTimingObs::default()
        });
    }
    let res2 = analyse(&snap);
    assert!(res2.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Skipped { rule_id, .. } if rule_id.as_str() == RULE_UNBOUNDED_IMAGE_WEIGHT
    )));
}

#[test]
fn disjoint_used_bytes_handles_nested_executed_and_unexecuted_ranges() {
    // Outer [0, 1000) count=1, inner [200, 500) count=0 (hole), inner [600, 700) count=5 (no double-count)
    let used = disjoint_used_bytes(&[(0, 1000, 1), (200, 500, 0), (600, 700, 5)]);
    assert_eq!(used, 700);
}

#[test]
fn flags_js_cpu_execution_budget_and_hotspot() {
    let snap = EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "content-encoding".to_owned(),
                    value: "br".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 100,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 512,
                body_truncated: false,
                body_text: "<html></html>".to_owned(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::Captured {
            data: crate::domain::BrowserEvidence {
                final_url: "https://example.com/".to_owned(),
                cpu_profile: Some(crate::domain::CpuProfileSummary {
                    script_eval_ms: 1_800,
                    total_sampled_ms: 2_100,
                    top_cpu_scripts: vec![crate::domain::CpuScriptSample {
                        url: "https://example.com/heavy.js".to_owned(),
                        self_ms: 920,
                        hit_count: 920,
                    }],
                }),
                ..crate::domain::BrowserEvidence::default()
            },
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    };
    let res = analyse(&snap);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_JS_CPU_BUDGET));
    assert!(ids.contains(&RULE_JS_CPU_HOTSPOT));
}

fn runtime_snapshot(performance: crate::domain::PerformanceRuntimeObs) -> EvidenceSnapshot {
    EvidenceSnapshot {
        target: AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 0,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.com/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "content-encoding".to_owned(),
                    value: "identity".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 100,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: 64,
                body_truncated: false,
                body_text: "<html></html>".to_owned(),
            },
        },
        tls: CollectorOutcome::Skipped {
            reason: "test".to_owned(),
        },
        browser: CollectorOutcome::Captured {
            data: crate::domain::BrowserEvidence {
                final_url: "https://example.com/".to_owned(),
                performance: Some(performance),
                ..crate::domain::BrowserEvidence::default()
            },
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

fn checked_rule_ids(checks: &[crate::domain::CheckStatus]) -> Vec<&str> {
    checks
        .iter()
        .map(|check| match check {
            crate::domain::CheckStatus::Passed { rule_id, .. }
            | crate::domain::CheckStatus::Failed { rule_id, .. }
            | crate::domain::CheckStatus::Skipped { rule_id, .. }
            | crate::domain::CheckStatus::Unavailable { rule_id, .. } => rule_id.as_str(),
        })
        .collect()
}

#[test]
fn absent_performance_observers_are_not_reported_as_zero_or_passing() {
    let snap = runtime_snapshot(crate::domain::PerformanceRuntimeObs::default());
    let res = analyse(&snap);

    let finding_ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(!finding_ids.contains(&RULE_RUNTIME_CLS));
    assert!(!finding_ids.contains(&RULE_JS_LONG_TASKS));

    assert!(res.checks.iter().any(|c| {
        matches!(c, crate::domain::CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_RUNTIME_CLS)
    }));
    assert!(res.checks.iter().any(|c| {
        matches!(c, crate::domain::CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_JS_LONG_TASKS)
    }));
    let _ = checked_rule_ids(&res.checks);
}

#[test]
fn observed_zero_cls_passes_without_a_finding() {
    let snap = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
        cls_thousandths: Some(0),
        cls_window_count: Some(1),
        layout_shift_count: Some(0),
        cls_observer_installed: true,
        long_task_count: Some(0),
        long_task_total_ms: Some(0),
        max_long_task_ms: Some(0),
        long_task_observer_installed: true,
        ..crate::domain::PerformanceRuntimeObs::default()
    });
    let res = analyse(&snap);

    let finding_ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(!finding_ids.contains(&RULE_RUNTIME_CLS));
    assert!(!finding_ids.contains(&RULE_JS_LONG_TASKS));
    assert!(checked_rule_ids(&res.checks).contains(&RULE_RUNTIME_CLS));
}

#[test]
fn inp_is_unavailable_when_event_timing_observer_not_installed() {
    let snap = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
        event_timing_observer_installed: false,
        inp_ms: Some(120),
        interaction_count: Some(1),
        ..crate::domain::PerformanceRuntimeObs::default()
    });
    let res = analyse(&snap);
    assert!(
        res.checks.iter().any(|c| matches!(
            c,
            CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_RUNTIME_INP
        )),
        "expected Unavailable for uninstalled Event Timing observer, got {:?}",
        res.checks
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_RUNTIME_INP)
    );
}

#[test]
fn inp_is_skipped_when_no_interaction_observed() {
    let snap = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
        event_timing_observer_installed: true,
        inp_ms: None,
        interaction_count: Some(0),
        ..crate::domain::PerformanceRuntimeObs::default()
    });
    let res = analyse(&snap);
    assert!(
        res.checks.iter().any(|c| matches!(
            c,
            CheckStatus::Skipped { rule_id, reason, .. }
                if rule_id.as_str() == RULE_RUNTIME_INP && reason.contains("no user interaction")
        )),
        "expected Skipped without interaction, got {:?}",
        res.checks
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_RUNTIME_INP)
    );
}

#[test]
fn inp_passes_when_within_200ms_and_emits_findings_above_thresholds() {
    let fast = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
        event_timing_observer_installed: true,
        inp_ms: Some(140),
        interaction_count: Some(2),
        ..crate::domain::PerformanceRuntimeObs::default()
    });
    let fast_res = analyse(&fast);
    assert!(fast_res.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Passed { rule_id, .. } if rule_id.as_str() == RULE_RUNTIME_INP
    )));
    assert!(
        !fast_res
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_RUNTIME_INP)
    );

    let medium = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
        event_timing_observer_installed: true,
        inp_ms: Some(320),
        interaction_count: Some(3),
        inp_event_type: Some("click".to_owned()),
        inp_target: Some("button#submit".to_owned()),
        ..crate::domain::PerformanceRuntimeObs::default()
    });
    let medium_res = analyse(&medium);
    let med_finding = medium_res
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_RUNTIME_INP)
        .expect("expected medium INP finding");
    assert_eq!(med_finding.severity, Severity::Medium);
    assert!(med_finding.summary.contains("320 ms"));
    assert!(med_finding.summary.contains("click on button#submit"));

    let slow = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
        event_timing_observer_installed: true,
        inp_ms: Some(640),
        interaction_count: Some(1),
        ..crate::domain::PerformanceRuntimeObs::default()
    });
    let slow_res = analyse(&slow);
    let slow_finding = slow_res
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_RUNTIME_INP)
        .expect("expected high INP finding");
    assert_eq!(slow_finding.severity, Severity::High);
}

#[test]
fn loaf_and_heap_dom_growth_respect_observer_gating_and_thresholds() {
    let unobs = runtime_snapshot(crate::domain::PerformanceRuntimeObs::default());
    let unobs_res = analyse(&unobs);
    assert!(unobs_res.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_RUNTIME_LOAF
    )));
    assert!(unobs_res.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_RUNTIME_HEAP_AND_DOM
    )));

    let heavy = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
        loaf_observer_installed: true,
        loaf_count: Some(3),
        loaf_total_blocking_ms: Some(320),
        max_loaf_ms: Some(350),
        js_heap_used_bytes: Some(120 * 1024 * 1024),
        dom_node_delta: Some(2_000),
        ..crate::domain::PerformanceRuntimeObs::default()
    });
    let heavy_res = analyse(&heavy);
    assert!(
        heavy_res
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_RUNTIME_LOAF && f.severity == Severity::High)
    );
    assert!(
        heavy_res
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_RUNTIME_HEAP_AND_DOM)
    );
}

#[test]
fn loaf_without_any_measurement_is_unavailable_not_passed() {
    let installed_but_silent = runtime_snapshot(crate::domain::PerformanceRuntimeObs {
        loaf_observer_installed: true,
        ..crate::domain::PerformanceRuntimeObs::default()
    });
    let res = analyse(&installed_but_silent);
    assert!(res.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Unavailable { rule_id, .. } if rule_id.as_str() == RULE_RUNTIME_LOAF
    )));
    assert!(!res.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Passed { rule_id, .. } if rule_id.as_str() == RULE_RUNTIME_LOAF
    )));
}
