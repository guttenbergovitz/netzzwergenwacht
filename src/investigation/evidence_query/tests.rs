use super::*;

use crate::domain::{
    AuditTarget, BrowserEvidence, CollectorOutcome, EvidenceRef, EvidenceSnapshot, EvidenceSource,
    RenderedBlockId, RenderedBlockIdentity, RenderedContentLimits, RenderedContentSegmentation,
    RenderedTextFingerprint, TargetPolicy,
};

fn base_snapshot() -> EvidenceSnapshot {
    EvidenceSnapshot {
        target: AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::default(),
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

fn sample_block(node: u32, kind: RenderedBlockKind, text: &str) -> RenderedContentBlock {
    RenderedContentBlock {
        node,
        kind,
        visibility: RenderedCssVisibility::Visible,
        visible_text: text.to_owned(),
        text_truncated: false,
        identity: Some(RenderedBlockIdentity {
            path: Some(vec!["main".to_owned(), "p".to_owned()]),
            id: RenderedBlockId::Unique {
                key: format!("id-digest-{node}"),
            },
        }),
        text_fingerprint: Some(RenderedTextFingerprint {
            version: 1,
            digest: format!("sha256-{node}"),
        }),
    }
}

#[test]
fn preserves_explicit_skipped_failed_and_unavailable_statuses() {
    let mut snapshot = base_snapshot();
    assert_eq!(
        query_rendered_content(&snapshot, &RenderedBlockFilter::default(), 0).status,
        EvidenceQueryStatus::Skipped {
            reason: "not collected".to_owned(),
        }
    );
    assert!(query_browser_evidence_from_snapshot(&snapshot).is_none());

    snapshot.browser = CollectorOutcome::Failed {
        error: "chromium timeout".to_owned(),
    };
    assert_eq!(
        query_rendered_content(&snapshot, &RenderedBlockFilter::default(), 0).status,
        EvidenceQueryStatus::Failed {
            error: "chromium timeout".to_owned(),
        }
    );
    assert_eq!(
        query_network_resources(&snapshot, &NetworkResourceFilter::default(), 0).status,
        EvidenceQueryStatus::Failed {
            error: "chromium timeout".to_owned(),
        }
    );
    assert_eq!(
        query_runtime_errors(&snapshot, &RuntimeErrorFilter::default(), 0).status,
        EvidenceQueryStatus::Failed {
            error: "chromium timeout".to_owned(),
        }
    );

    let summary = query_browser_evidence_from_snapshot(&snapshot).unwrap();
    assert_eq!(summary.collection_status, "failed");

    snapshot.browser = CollectorOutcome::Captured {
        data: BrowserEvidence::default(),
    };
    assert_eq!(
        query_rendered_content(&snapshot, &RenderedBlockFilter::default(), 0).status,
        EvidenceQueryStatus::Unavailable {
            reason: "rendered_content segmentation not present in browser evidence".to_owned(),
        }
    );
}

#[test]
fn rendered_content_query_paginates_filters_and_omits_raw_visible_text() {
    let mut snapshot = base_snapshot();
    let mut blocks: Vec<RenderedContentBlock> = (1..=18)
        .map(|node| {
            sample_block(
                node,
                RenderedBlockKind::Paragraph,
                "secret-canary-prose second-word",
            )
        })
        .collect();
    blocks[0].kind = RenderedBlockKind::Main;
    blocks[1].visibility = RenderedCssVisibility::Hidden;
    blocks[1].identity = Some(RenderedBlockIdentity {
        path: None,
        id: RenderedBlockId::Absent,
    });

    snapshot.browser = CollectorOutcome::Captured {
        data: BrowserEvidence {
            rendered_content: Some(RenderedContentSegmentation {
                viewport_width: 1280,
                viewport_height: 720,
                blocks,
                limits: RenderedContentLimits {
                    nodes: false,
                    depth: false,
                    blocks: false,
                },
                id_census_complete: Some(true),
                page_key: Some("page-sha256".to_owned()),
            }),
            ..BrowserEvidence::default()
        },
    };

    let page0 = query_rendered_content(&snapshot, &RenderedBlockFilter::default(), 0);
    assert_eq!(page0.status, EvidenceQueryStatus::Captured);
    assert_eq!(page0.total_matching, 18);
    assert_eq!(page0.blocks.len(), PAGE_SIZE);
    assert_eq!(page0.next_offset, Some(16));
    assert_eq!(page0.blocks[0].visible_word_count, 2);

    let page1 = query_rendered_content(&snapshot, &RenderedBlockFilter::default(), 16);
    assert_eq!(page1.blocks.len(), 2);
    assert_eq!(page1.blocks[0].node, 17);
    assert_eq!(page1.next_offset, None);

    let context_json = rendered_content_context(Some(&snapshot));
    assert!(
        !context_json.contains("secret-canary-prose"),
        "prompt context must never serialise raw visible_text"
    );
    assert!(context_json.contains("sha256-1"));

    // Citation validation accepts only nodes on page 0 (1..=16) and rejects 17 or 999.
    let refs = cited_rendered_block_refs(&snapshot, &[1, 1, 17, 999]);
    assert_eq!(refs.len(), 1);
    assert_eq!(
        refs[0],
        EvidenceRef::new(
            EvidenceSource::BrowserRuntime,
            "rendered-block-node=1:kind=main:visibility=visible"
        )
    );

    let filter = RenderedBlockFilter {
        kind: Some(RenderedBlockKind::Paragraph),
        visibility: Some(RenderedCssVisibility::Visible),
        require_unique_id: true,
    };
    let filtered = query_rendered_content(&snapshot, &filter, 0);
    assert_eq!(filtered.total_matching, 16);
}

#[test]
fn filters_network_resources_and_runtime_errors_from_snapshot() {
    let mut snapshot = base_snapshot();
    snapshot.browser = CollectorOutcome::Partial {
        data: BrowserEvidence {
            final_url: "https://example.org/".to_owned(),
            resources_truncated: true,
            resources: vec![
                ResourceTimingObs {
                    url: "https://example.org/app.js".to_owned(),
                    resource_type: "script".to_owned(),
                    duration_ms: Some(420),
                    transfer_size: Some(90_000),
                    status_code: Some(200),
                    ..ResourceTimingObs::default()
                },
                ResourceTimingObs {
                    url: "https://cdn.thirdparty.example/Pixel.js".to_owned(),
                    resource_type: "script".to_owned(),
                    duration_ms: Some(45),
                    transfer_size: Some(2_000),
                    status_code: Some(502),
                    ..ResourceTimingObs::default()
                },
            ],
            console_errors: vec![
                ConsoleErrorEvent {
                    level: "error".to_owned(),
                    text: "CSP violation".to_owned(),
                    error_kind: Some("csp_violation".to_owned()),
                    ..ConsoleErrorEvent::default()
                },
                ConsoleErrorEvent {
                    level: "error".to_owned(),
                    text: "Uncaught TypeError".to_owned(),
                    error_kind: Some("uncaught_exception".to_owned()),
                    ..ConsoleErrorEvent::default()
                },
            ],
            ..BrowserEvidence::default()
        },
        warnings: vec!["navigation soft timeout".to_owned()],
    };

    let res_page = query_network_resources(
        &snapshot,
        &NetworkResourceFilter {
            resource_type: Some("SCRIPT"),
            min_duration_ms: None,
            min_transfer_bytes: None,
            status_error_only: true,
        },
        0,
    );
    assert!(matches!(
        res_page.status,
        EvidenceQueryStatus::Partial { .. }
    ));
    assert!(res_page.resources_truncated);
    assert_eq!(res_page.total_matching, 1);
    assert_eq!(res_page.resources[0].status_code, Some(502));

    let err_page = query_runtime_errors(
        &snapshot,
        &RuntimeErrorFilter {
            error_kind: Some("CSP_VIOLATION"),
        },
        0,
    );
    assert_eq!(err_page.total_matching, 1);
    assert_eq!(err_page.console_errors[0].text, "CSP violation");

    let summary = query_browser_evidence_from_snapshot(&snapshot).unwrap();
    assert_eq!(summary.collection_status, "partial");
    assert_eq!(summary.resource_count, 2);
    assert_eq!(summary.total_transfer_bytes, Some(92_000));
    assert_eq!(
        summary.third_party_hosts,
        vec!["cdn.thirdparty.example".to_owned()]
    );
    assert_eq!(summary.runtime_error_counts.get("csp_violation"), Some(&1));
}

#[test]
fn network_filters_and_summaries_exclude_unobserved_numeric_values() {
    let mut snapshot = base_snapshot();
    snapshot.browser = CollectorOutcome::Captured {
        data: BrowserEvidence {
            final_url: "https://example.org/".to_owned(),
            resources: vec![
                ResourceTimingObs {
                    url: "https://example.org/app.js".to_owned(),
                    resource_type: "script".to_owned(),
                    duration_ms: Some(900),
                    transfer_size: Some(4_096),
                    status_code: Some(200),
                    ..ResourceTimingObs::default()
                },
                ResourceTimingObs {
                    url: "https://example.org/unknown.js".to_owned(),
                    resource_type: "script".to_owned(),
                    duration_ms: None,
                    transfer_size: None,
                    status_code: None,
                    ..ResourceTimingObs::default()
                },
            ],
            ..BrowserEvidence::default()
        },
    };

    let slow = query_network_resources(
        &snapshot,
        &NetworkResourceFilter {
            min_duration_ms: Some(500),
            ..NetworkResourceFilter::default()
        },
        0,
    );
    assert_eq!(slow.total_matching, 1);
    assert_eq!(slow.resources[0].url, "https://example.org/app.js");

    let large = query_network_resources(
        &snapshot,
        &NetworkResourceFilter {
            min_transfer_bytes: Some(1),
            ..NetworkResourceFilter::default()
        },
        0,
    );
    assert_eq!(large.total_matching, 1);

    let unfiltered = query_network_resources(&snapshot, &NetworkResourceFilter::default(), 0);
    assert_eq!(unfiltered.total_matching, 2);

    let summary = query_browser_evidence_from_snapshot(&snapshot).expect("captured browser");
    assert_eq!(
        summary.total_transfer_bytes, None,
        "an unobserved transfer size must make the total unknown, not zero"
    );
    assert_eq!(summary.slowest_resources.len(), 1);
    assert_eq!(summary.slowest_resources[0].duration_ms, Some(900));
}

#[test]
fn third_party_cookie_filter_requires_an_observed_relationship() {
    let mut snapshot = base_snapshot();
    let cookie = |name: &str, third_party: Option<bool>| crate::domain::RuntimeCookieObs {
        name: name.to_owned(),
        domain: "example.org".to_owned(),
        path: "/".to_owned(),
        secure: true,
        http_only: true,
        same_site: crate::domain::CookieSameSiteMode::Lax,
        session: true,
        value_byte_len: 12,
        third_party,
        has_security_prefix: false,
        observed_before_consent: None,
    };
    snapshot.browser = CollectorOutcome::Captured {
        data: BrowserEvidence {
            cookie_and_storage: Some(crate::domain::CookieAndStorageInventory {
                cookies: vec![
                    cookie("observed_third_party", Some(true)),
                    cookie("observed_first_party", Some(false)),
                    cookie("unknown_scope", None),
                ],
                storage_keys: Vec::new(),
                indexed_db_count: 0,
                indexed_db_databases: Vec::new(),
                indexed_db_enumerated: false,
                cookies_enumerated: true,
                storage_enumerated: true,
                limits: crate::domain::CookieStorageLimits::default(),
            }),
            ..BrowserEvidence::default()
        },
    };

    let page = query_storage_and_cookies(
        &snapshot,
        &StorageCookieFilter {
            only_third_party_cookies: true,
            ..StorageCookieFilter::default()
        },
        0,
    );
    assert_eq!(page.total_matching_cookies, 1);
    assert_eq!(page.cookies[0].name, "observed_third_party");
}
