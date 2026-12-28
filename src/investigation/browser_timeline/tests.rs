use super::*;
use crate::domain::{AuditTarget, BrowserEvidence, RequestHop, TargetPolicy};

fn sample_snapshot() -> EvidenceSnapshot {
    EvidenceSnapshot {
        target: AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap(),
        captured_at_unix_secs: 0,
        http: CollectorOutcome::default(),
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::Captured {
            data: BrowserEvidence::default(),
        },
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

#[test]
fn queries_retained_events_and_validates_citations_against_the_supplied_page() {
    let mut snapshot = sample_snapshot();
    assert!(query_browser_timeline(&snapshot, 0).is_none());
    let mut timeline = BrowserTimeline {
        events: Vec::new(),
        truncated: false,
        end: TimelineEnd::ObservationEnded,
    };
    let CollectorOutcome::Captured { data } = &mut snapshot.browser else {
        panic!("expected captured browser evidence");
    };
    data.timeline = Some(timeline.clone());
    assert_eq!(
        query_browser_timeline(&snapshot, 0).unwrap().events.len(),
        0
    );

    timeline.events = (1..=17)
        .map(|sequence| BrowserTimelineEvent {
            sequence,
            time: None,
            request: None,
            frame: None,
            loader: None,
            detail: BrowserEventDetail::NetworkFailure,
        })
        .collect();
    snapshot.browser = CollectorOutcome::Partial {
        data: BrowserEvidence {
            timeline: Some(timeline),
            ..BrowserEvidence::default()
        },
        warnings: vec!["fixture warning".to_owned()],
    };
    let page = query_browser_timeline(&snapshot, 0).unwrap();
    assert!(page.browser_partial);
    assert_eq!(page.next_offset, Some(16));
    assert_eq!(
        query_browser_timeline(&snapshot, 16).unwrap().events[0].sequence,
        17
    );
    assert_eq!(cited_event_refs(&snapshot, &[1, 1, 17, 100]).len(), 1);
}

#[test]
fn filtered_timeline_preserves_skipped_failed_and_unavailable_status() {
    let mut snapshot = sample_snapshot();
    snapshot.browser = CollectorOutcome::Skipped {
        reason: "not collected".to_owned(),
    };
    let skipped = query_browser_timeline_filtered(&snapshot, &BrowserTimelineFilter::default(), 0);
    assert_eq!(
        skipped.status,
        EvidenceQueryStatus::Skipped {
            reason: "not collected".to_owned()
        }
    );

    snapshot.browser = CollectorOutcome::Failed {
        error: "chromium timeout".to_owned(),
    };
    let failed = query_browser_timeline_filtered(&snapshot, &BrowserTimelineFilter::default(), 0);
    assert_eq!(
        failed.status,
        EvidenceQueryStatus::Failed {
            error: "chromium timeout".to_owned()
        }
    );

    snapshot.browser = CollectorOutcome::Captured {
        data: BrowserEvidence {
            timeline: None,
            ..BrowserEvidence::default()
        },
    };
    let unavailable =
        query_browser_timeline_filtered(&snapshot, &BrowserTimelineFilter::default(), 0);
    assert_eq!(
        unavailable.status,
        EvidenceQueryStatus::Unavailable {
            reason: "browser timeline was not captured".to_owned()
        }
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "One fixture-and-assert scenario; splitting it would hide the setup"
)]
fn reconstructs_redirect_and_failure_request_chains_and_validates_chain_citations() {
    let timeline = BrowserTimeline {
        events: vec![
            BrowserTimelineEvent {
                sequence: 1,
                time: None,
                request: Some(RequestHop {
                    id: "req-1".to_owned(),
                    hop: Some(0),
                }),
                frame: None,
                loader: None,
                detail: BrowserEventDetail::RequestStarted {
                    method: Some("GET".to_owned()),
                    origin: Some("https://example.org".to_owned()),
                    endpoint_path: Some("/start".to_owned()),
                    resource_type: Some("document".to_owned()),
                    initiator_type: Some("other".to_owned()),
                },
            },
            BrowserTimelineEvent {
                sequence: 2,
                time: None,
                request: Some(RequestHop {
                    id: "req-1".to_owned(),
                    hop: Some(0),
                }),
                frame: None,
                loader: None,
                detail: BrowserEventDetail::Redirect {
                    status: Some(302),
                    origin: Some("https://example.org".to_owned()),
                    endpoint_path: Some("/start".to_owned()),
                },
            },
            BrowserTimelineEvent {
                sequence: 18,
                time: None,
                request: Some(RequestHop {
                    id: "req-1".to_owned(),
                    hop: Some(1),
                }),
                frame: None,
                loader: None,
                detail: BrowserEventDetail::Response {
                    status: Some(200),
                    origin: Some("https://cdn.example.org".to_owned()),
                    endpoint_path: Some("/final".to_owned()),
                    mime_type: Some("text/html".to_owned()),
                    cache_source: None,
                    timing: None,
                },
            },
            BrowserTimelineEvent {
                sequence: 19,
                time: None,
                request: Some(RequestHop {
                    id: "req-1".to_owned(),
                    hop: Some(1),
                }),
                frame: None,
                loader: None,
                detail: BrowserEventDetail::Completed {
                    encoded_bytes: Some(4096),
                },
            },
            BrowserTimelineEvent {
                sequence: 20,
                time: None,
                request: Some(RequestHop {
                    id: "req-2".to_owned(),
                    hop: Some(0),
                }),
                frame: None,
                loader: None,
                detail: BrowserEventDetail::RequestStarted {
                    method: Some("POST".to_owned()),
                    origin: Some("https://api.example.org".to_owned()),
                    endpoint_path: Some("/v1/items".to_owned()),
                    resource_type: Some("xhr".to_owned()),
                    initiator_type: Some("script".to_owned()),
                },
            },
            BrowserTimelineEvent {
                sequence: 21,
                time: None,
                request: Some(RequestHop {
                    id: "req-2".to_owned(),
                    hop: Some(0),
                }),
                frame: None,
                loader: None,
                detail: BrowserEventDetail::PolicyBlocked {
                    origin: Some("https://api.example.org".to_owned()),
                    endpoint_path: Some("/v1/items".to_owned()),
                },
            },
        ],
        truncated: false,
        end: TimelineEnd::ObservationEnded,
    };

    let mut snapshot = sample_snapshot();
    snapshot.browser = CollectorOutcome::Captured {
        data: BrowserEvidence {
            timeline: Some(timeline),
            ..BrowserEvidence::default()
        },
    };

    let all_chains = query_request_chains(&snapshot, &RequestChainFilter::default(), 0);
    assert_eq!(all_chains.status, EvidenceQueryStatus::Captured);
    assert_eq!(all_chains.total_matching, 2);
    assert_eq!(all_chains.chains[0].request_id, "req-1");
    assert_eq!(all_chains.chains[0].redirect_hops, 1);
    assert_eq!(
        all_chains.chains[0].origins,
        vec!["https://example.org", "https://cdn.example.org"]
    );
    assert_eq!(all_chains.chains[0].final_status, Some(200));
    assert_eq!(all_chains.chains[0].encoded_bytes, Some(4096));
    assert_eq!(all_chains.chains[0].outcome, RequestChainOutcome::Completed);
    assert_eq!(all_chains.chains[0].sequences, vec![1, 2, 18, 19]);

    assert_eq!(all_chains.chains[1].request_id, "req-2");
    assert_eq!(
        all_chains.chains[1].outcome,
        RequestChainOutcome::PolicyBlocked
    );

    let failed_only = query_request_chains(
        &snapshot,
        &RequestChainFilter {
            only_failures: true,
            ..RequestChainFilter::default()
        },
        0,
    );
    assert_eq!(failed_only.total_matching, 1);
    assert_eq!(failed_only.chains[0].request_id, "req-2");

    let refs = cited_chain_event_refs(&snapshot, &[2, 18, 999]);
    assert_eq!(refs.len(), 2);
    assert_eq!(refs[0].detail, "timeline-event=2");
    assert_eq!(refs[1].detail, "timeline-event=18");
}
