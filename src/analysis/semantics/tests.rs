use super::*;

#[test]
fn detects_duplicate_ids_and_heading_skip() {
    let html = r#"<html><body><main>
        <h1 id="x">One</h1><h3 id="x">Skipped</h3>
    </main></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_DUPLICATE_IDS)
    );
    assert!(
        res.findings.iter().any(|f| {
            f.rule_id.as_str() == RULE_HEADING_HIERARCHY && f.title.contains("Skipped")
        })
    );
}

#[test]
fn detects_clickable_div_and_nested_button() {
    let html = r#"<html><body><main><h1>Ok</h1>
        <div onclick="go()">Click</div>
        <a href="/a"><button>Nested</button></a>
    </main></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_INTERACTIVE_SEMANTICS
                && f.severity == Severity::High)
    );
}

#[test]
fn flags_missing_charset_and_skip_link() {
    let html = r#"<html><head><title>T</title></head><body>
        <nav><a href="/home">Home</a></nav><main><h1>Hi</h1></main>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_CHARSET)
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_SKIP_LINK)
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_FAVICON)
    );
}

#[test]
fn flags_meta_refresh() {
    let html = r#"<html><head><meta charset="utf-8"><meta http-equiv="refresh" content="3;url=/other"><link rel="icon" href="/favicon.ico"></head><body><main><h1>Hi</h1></main></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_META_REFRESH)
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_FAVICON)
    );
}

#[test]
fn flags_duplicate_main_and_empty_headings() {
    let html = r#"<html><head><meta charset="utf-8"><link rel="icon" href="/f.ico"></head>
        <body><main><h1>Main</h1></main><main><h2></h2></main></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_DUPLICATE_MAIN));
    assert!(ids.contains(&RULE_EMPTY_HEADING));
}

#[test]
fn flags_missing_doctype_and_broken_label_for() {
    let html = r#"<html><body><label for="missing_input">Email</label></body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_INVALID_DOCTYPE));
    assert!(ids.contains(&RULE_INVALID_LABEL_ASSOC));
}

#[test]
fn flags_form_missing_submit_and_nested_interactive() {
    let html = r#"<!doctype html><html><body>
        <form action="/search"><input type="text"></form>
        <a href="/x"><button type="button">Nested</button></a>
    </body></html>"#;
    let obs = DocumentObservations::from_html(html);
    let res = analyse(&obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_FORM_MISSING_SUBMIT));
    assert!(ids.contains(&RULE_NESTED_INTERACTIVE));
}

#[test]
fn vnu_outcome_maps_skipped_failed_passed_and_errors() {
    use crate::adapters::vnu::{VnuEvidence, VnuMessage};

    let mut findings = Vec::new();
    let mut checks = Vec::new();
    analyse_vnu_outcome(
        &CollectorOutcome::Skipped {
            reason: "vnu missing".to_owned(),
        },
        &mut findings,
        &mut checks,
    );
    assert_eq!(findings.len(), 0);
    assert!(matches!(checks[0], CheckStatus::Skipped { .. }));

    checks.clear();
    analyse_vnu_outcome(
        &CollectorOutcome::Failed {
            error: "timeout".to_owned(),
        },
        &mut findings,
        &mut checks,
    );
    assert_eq!(findings.len(), 0);
    assert!(matches!(checks[0], CheckStatus::Unavailable { .. }));

    checks.clear();
    analyse_vnu_outcome(
        &CollectorOutcome::Captured {
            data: VnuEvidence {
                error_count: 0,
                warning_count: 1,
                messages: vec![VnuMessage {
                    kind: "info".to_owned(),
                    message: "Trailing slash".to_owned(),
                    line: Some(1),
                    column: Some(10),
                }],
                truncated: false,
            },
        },
        &mut findings,
        &mut checks,
    );
    assert_eq!(findings.len(), 0);
    assert!(matches!(checks[0], CheckStatus::Passed { .. }));

    checks.clear();
    analyse_vnu_outcome(
        &CollectorOutcome::Captured {
            data: VnuEvidence {
                error_count: 1,
                warning_count: 0,
                messages: vec![VnuMessage {
                    kind: "error".to_owned(),
                    message: "Stray end tag".to_owned(),
                    line: Some(4),
                    column: Some(2),
                }],
                truncated: false,
            },
        },
        &mut findings,
        &mut checks,
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id.as_str(), RULE_VNU_CONFORMANCE);
    assert!(matches!(checks[0], CheckStatus::Failed { .. }));
}

#[test]
fn vnu_unavailable_collector_maps_to_unavailable_check_not_skipped() {
    let mut findings = Vec::new();
    let mut checks = Vec::new();
    analyse_vnu_outcome(
        &CollectorOutcome::Unavailable {
            reason: "Nu HTML Checker binary not installed".to_owned(),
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
