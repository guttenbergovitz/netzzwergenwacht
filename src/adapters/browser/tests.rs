use super::*;

#[test]
fn parses_browser_evidence_json_fixture() {
    let raw = r#"{
        "final_url": "https://example.org/",
        "browser_version": "HeadlessChrome/131.0",
        "console_errors": [
            { "level": "error", "text": "Uncaught TypeError" }
        ],
        "failed_requests": [
            { "url": "https://example.org/missing.js", "error_text": "HTTP 404", "status_code": 404 }
        ],
        "viewports": [
            {
                "viewport_name": "mobile",
                "width": 390,
                "height": 844,
                "has_horizontal_overflow": true,
                "broken_images": [{ "src": "/broken.png", "natural_width": 0 }],
                "screenshot_path": null
            }
        ]
    }"#;

    let parsed = parse_browser_json(raw).unwrap();
    assert_eq!(parsed.final_url, "https://example.org/");
    assert_eq!(parsed.console_errors.len(), 1);
    assert_eq!(parsed.failed_requests.len(), 1);
    assert_eq!(parsed.viewports.len(), 1);
    assert!(parsed.viewports[0].has_horizontal_overflow);
}

#[test]
fn rejects_empty_final_url() {
    let raw = r#"{
        "final_url": "   ",
        "browser_version": null,
        "console_errors": [],
        "failed_requests": [],
        "viewports": []
    }"#;
    assert!(parse_browser_json(raw).is_err());
    assert!(matches!(
        parse_browser_outcome(raw),
        CollectorOutcome::Failed { .. }
    ));
}

#[test]
fn load_timed_out_produces_partial_outcome_with_warning() {
    let raw = r#"{
        "final_url": "https://example.org/",
        "browser_version": "HeadlessChrome/131.0",
        "load_timed_out": true,
        "console_errors": [],
        "failed_requests": [],
        "viewports": []
    }"#;
    match parse_browser_outcome(raw) {
        CollectorOutcome::Partial { data, warnings } => {
            assert_eq!(data.final_url, "https://example.org/");
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains("Page.loadEventFired timed out"));
        }
        other => panic!("expected Partial outcome, got {other:?}"),
    }
}

#[test]
fn load_completed_produces_captured_outcome() {
    let raw = r#"{
        "final_url": "https://example.org/",
        "browser_version": "HeadlessChrome/131.0",
        "load_timed_out": false,
        "console_errors": [],
        "failed_requests": [],
        "viewports": []
    }"#;
    assert!(matches!(
        parse_browser_outcome(raw),
        CollectorOutcome::Captured { .. }
    ));
}

#[test]
fn truncated_resources_or_images_produce_partial_outcome() {
    let raw = r#"{
        "final_url": "https://example.org/",
        "browser_version": "HeadlessChrome/131.0",
        "load_timed_out": false,
        "resources_truncated": true,
        "rendered_images_truncated": true,
        "console_errors": [],
        "failed_requests": [],
        "viewports": []
    }"#;
    match parse_browser_outcome(raw) {
        CollectorOutcome::Partial { data, warnings } => {
            assert!(data.resources_truncated);
            assert!(data.rendered_images_truncated);
            assert_eq!(warnings.len(), 2);
        }
        other => panic!("expected Partial outcome, got {other:?}"),
    }
}

#[test]
fn parse_browser_json_gates_inp_on_observer_and_interaction_count() {
    let no_interaction = r#"{
        "final_url": "https://example.org/",
        "console_errors": [],
        "failed_requests": [],
        "viewports": [],
        "performance": {
            "event_timing_observer_installed": true,
            "inp_ms": 0,
            "interaction_count": 0,
            "inp_event_type": "click"
        }
    }"#;
    let parsed = parse_browser_json(no_interaction).expect("valid JSON");
    let perf = parsed.performance.expect("performance");
    assert!(perf.event_timing_observer_installed);
    assert_eq!(perf.inp_ms, None);
    assert_eq!(perf.inp_event_type, None);

    let with_interaction = r#"{
        "final_url": "https://example.org/",
        "console_errors": [],
        "failed_requests": [],
        "viewports": [],
        "performance": {
            "event_timing_observer_installed": true,
            "inp_ms": 245,
            "interaction_count": 2,
            "inp_event_type": "click",
            "inp_target": "button#go"
        }
    }"#;
    let parsed = parse_browser_json(with_interaction).expect("valid JSON");
    let perf = parsed.performance.expect("performance");
    assert_eq!(perf.inp_ms, Some(245));
    assert_eq!(perf.interaction_count, Some(2));
    assert_eq!(perf.inp_event_type.as_deref(), Some("click"));
    assert_eq!(perf.inp_target.as_deref(), Some("button#go"));
}
