use super::*;
use crate::domain::{AuditTarget, HttpHeader, Measurement, MeasurementUnit, TargetPolicy};

fn http_with_html(html: &str) -> (HttpEvidence, DocumentObservations) {
    let _ = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
    let http = HttpEvidence {
        final_url: "https://example.com/".to_owned(),
        status_code: 200,
        redirect_chain: Vec::new(),
        headers: vec![HttpHeader {
            name: "content-type".to_owned(),
            value: "text/html".to_owned(),
        }],
        elapsed_ms: Measurement::Measured {
            value: 10,
            unit: MeasurementUnit::Milliseconds,
        },
        body_bytes: html.len(),
        body_truncated: false,
        body_text: html.to_owned(),
    };
    let obs = DocumentObservations::from_html(html);
    (http, obs)
}

#[test]
fn passes_for_valid_search_metadata() {
    let html = r#"<html><head>
        <title>NetzZwergenWacht Audit Engine</title>
        <meta name="description" content="External web auditing engine.">
        <link rel="canonical" href="https://example.com/">
        <meta property="og:title" content="NetzZwergenWacht">
        <meta property="og:description" content="External web auditing engine.">
        <meta property="og:image" content="https://example.com/og.png">
    </head><body><h1>NetzZwergenWacht</h1></body></html>"#;
    let (http, obs) = http_with_html(html);
    let res = analyse(&http, &obs);
    assert_eq!(res.findings.len(), 0);
    assert_eq!(res.checks.len(), ALL_RULES.len());
}

#[test]
fn flags_invalid_hreflang_and_malformed_json_ld() {
    let html = r#"<html><head>
        <title>NetzZwergenWacht Audit Engine</title>
        <meta name="description" content="External web auditing engine.">
        <link rel="canonical" href="https://example.com/">
        <link rel="alternate" hreflang="en" href="/en">
        <link rel="alternate" hreflang="en" href="https://example.com/en">
        <script type="application/ld+json">{invalid json</script>
    </head><body><h1>Main</h1></body></html>"#;
    let (http, obs) = http_with_html(html);
    let res = analyse(&http, &obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_HREFLANG)
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_JSON_LD)
    );
}

#[test]
fn allows_optional_x_default_and_rejects_invalid_json_ld_array_item() {
    let html = r#"<html><head>
        <title>NetzZwergenWacht Audit Engine</title>
        <meta name="description" content="External web auditing engine.">
        <link rel="canonical" href="https://example.com/">
        <link rel="alternate" hreflang="en" href="https://example.com/en">
        <link rel="alternate" hreflang="de" href="https://example.com/de">
        <script type="application/ld+json">[{"foo":"bar"}]</script>
    </head><body><h1>Main</h1></body></html>"#;
    let (http, obs) = http_with_html(html);
    let res = analyse(&http, &obs);
    assert!(
        !res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_HREFLANG)
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_JSON_LD)
    );
}

#[test]
fn flags_relative_canonical_and_missing_feed_on_substantive_page() {
    let words = vec!["Editorial article paragraph word"; 40].join(" ");
    let html = format!(
        r#"<html><head>
            <title>NetzZwergenWacht Article</title>
            <meta name="description" content="External web auditing engine.">
            <link rel="canonical" href="/relative-path">
        </head><body><h1>Article</h1><p>{words}</p></body></html>"#
    );
    let (http, obs) = http_with_html(&html);
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_CANONICAL_ABSOLUTE));
    assert!(ids.contains(&RULE_FEED_AUTODISCOVERY));
}

#[test]
fn flags_missing_hreflang_self_ref_and_missing_og_image() {
    let html = r#"<html><head>
        <title>NetzZwergenWacht</title>
        <meta name="description" content="Desc">
        <link rel="canonical" href="https://example.com/">
        <link rel="alternate" hreflang="de" href="https://example.com/de">
        <meta property="og:title" content="NZW">
    </head><body><h1>NZW</h1></body></html>"#;
    let (http, obs) = http_with_html(html);
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_HREFLANG_SELF_REF));
    assert!(ids.contains(&RULE_SOCIAL_IMAGE));
}

#[test]
fn flags_multiple_titles_canonicals_and_js_rendering_dependency() {
    let padding = "<!-- pad -->".repeat(50);
    let html = format!(
        r#"<html><head>
            <title>One</title><title>Two</title>
            <link rel="canonical" href="https://example.com/a">
            <link rel="canonical" href="https://example.com/b">
            <script src="/a.js"></script><script src="/b.js"></script>
        </head><body><div id="root">{padding}</div></body></html>"#
    );
    let (http, obs) = http_with_html(&html);
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_MULTIPLE_TITLES));
    assert!(ids.contains(&RULE_MULTIPLE_CANONICALS));
    assert!(ids.contains(&RULE_AX_RENDERING_DEP));
}

#[test]
fn flags_noindex_canonical_conflict_and_typeless_json_ld() {
    let html = r#"<html><head>
        <meta name="robots" content="noindex">
        <link rel="canonical" href="https://example.com/other">
        <script type="application/ld+json">{"@context":"https://schema.org","name":"NoType"}</script>
    </head><body></body></html>"#;
    let (http, obs) = http_with_html(html);
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_NOINDEX_CANONICAL_CONFLICT));
    assert!(ids.contains(&RULE_EMPTY_JSON_LD_ENTITIES));
}

#[test]
fn flags_robots_header_conflict_and_og_url_mismatch() {
    let html = r#"<html><head>
        <meta name="robots" content="index,follow">
        <link rel="canonical" href="https://example.com/product">
        <meta property="og:url" content="https://example.com/old-product">
    </head><body></body></html>"#;
    let (mut http, obs) = http_with_html(html);
    http.headers.push(crate::domain::HttpHeader {
        name: "X-Robots-Tag".to_owned(),
        value: "noindex".to_owned(),
    });
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_ROBOTS_HEADER_CONFLICT));
    assert!(ids.contains(&RULE_OG_URL_MISMATCH));
}

#[test]
fn ignores_non_executable_scripts_for_ax_rendering_dependency() {
    let padding = "<!-- pad -->".repeat(50);
    let html = format!(
        r#"<html><head>
            <title>JSON-LD only page</title>
            <script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebPage"}}</script>
            <script type="importmap">{{"imports":{{}}}}</script>
            <script type="text/template"><div>tmpl</div></script>
            <script type="text/plain">note</script>
        </head><body><p>Minimal static notice.</p>{padding}</body></html>"#
    );
    let (http, obs) = http_with_html(&html);
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        !ids.contains(&RULE_AX_RENDERING_DEP),
        "non-executable data/template scripts must not trigger {RULE_AX_RENDERING_DEP}"
    );
}

#[test]
fn flags_url_hygiene_session_ids_and_excessive_length() {
    let html = "<html><head><title>Page</title></head><body></body></html>";
    let (mut http, obs) = http_with_html(html);
    http.final_url = format!(
        "https://example.com/shop/{}?PHPSESSID=abc123",
        "segment-".repeat(15)
    );
    let res = analyse(&http, &obs);
    let finding = res
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_URL_HYGIENE)
        .expect("expected URL hygiene finding");
    assert!(finding.summary.contains("session identifier in URL"));
    assert!(finding.summary.contains("URL exceeds 115 characters"));
}

#[test]
fn flags_canonical_header_mismatch() {
    let html = r#"<html><head>
        <link rel="canonical" href="https://example.com/a">
    </head><body></body></html>"#;
    let (mut http, obs) = http_with_html(html);
    http.headers.push(crate::domain::HttpHeader {
        name: "link".to_owned(),
        value: r#"<https://example.com/b>; rel="canonical""#.to_owned(),
    });
    let res = analyse(&http, &obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_CANONICAL_HEADER_MISMATCH)
    );
}

#[test]
fn flags_module_and_classic_executable_scripts_for_ax_rendering_dependency() {
    let padding = "<!-- pad -->".repeat(50);
    let html = format!(
        r#"<html><head>
            <title>SPA shell</title>
            <script type="module" src="/app.mjs"></script>
            <script type="text/javascript; charset=utf-8" src="/vendor.js"></script>
        </head><body><div id="root">{padding}</div></body></html>"#
    );
    let (http, obs) = http_with_html(&html);
    let res = analyse(&http, &obs);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_AX_RENDERING_DEP));
}

#[test]
fn skips_indexability_metadata_on_http_error_responses_while_keeping_a11y_active() {
    let html = "<html><body><h1>Not Found</h1></body></html>";
    let (mut http, obs) = http_with_html(html);
    http.status_code = 404;

    let seo = analyse(&http, &obs);
    for rule_id in [
        RULE_TITLE,
        RULE_TITLE_LENGTH,
        RULE_DESCRIPTION,
        RULE_CANONICAL,
        RULE_CANONICAL_ABSOLUTE,
        RULE_SOCIAL,
        RULE_SOCIAL_IMAGE,
    ] {
        assert!(
            seo.findings.iter().all(|f| f.rule_id.as_str() != rule_id),
            "non-indexable 404 must not emit SEO finding for {rule_id}"
        );
        assert!(
            seo.checks.iter().any(|c| matches!(
                c,
                CheckStatus::Skipped { rule_id: id, .. } if id.as_str() == rule_id
            )),
            "expected {rule_id} to be recorded as Skipped on 404"
        );
    }

    let a11y = crate::analysis::accessibility::analyse(&obs);
    let a11y_ids: Vec<&str> = a11y.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(a11y_ids.contains(&"a11y.doc.title_presence"));
    assert!(a11y_ids.contains(&"a11y.doc.lang"));
}

#[test]
fn separates_missing_title_from_suboptimal_title_length() {
    let (missing_http, missing_obs) = http_with_html("<html><body><h1>No title</h1></body></html>");
    let missing = analyse(&missing_http, &missing_obs);
    assert!(
        missing
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_TITLE)
    );
    assert!(
        missing
            .findings
            .iter()
            .all(|f| f.rule_id.as_str() != RULE_TITLE_LENGTH)
    );
    assert!(missing.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Skipped { rule_id, .. } if rule_id.as_str() == RULE_TITLE_LENGTH
    )));

    let (short_http, short_obs) = http_with_html(
        "<html><head><title>Short Ttl</title></head><body><h1>Hi</h1></body></html>",
    );
    let short = analyse(&short_http, &short_obs);
    assert!(
        short
            .findings
            .iter()
            .all(|f| f.rule_id.as_str() != RULE_TITLE)
    );
    assert!(
        short
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_TITLE_LENGTH)
    );
    assert!(short.checks.iter().any(|c| matches!(
        c,
        CheckStatus::Passed { rule_id, .. } if rule_id.as_str() == RULE_TITLE
    )));
}

#[test]
fn flags_content_video_missing_video_object_schema() {
    let (http, obs) = http_with_html(
        r#"<html><body><video src="/demo.mp4" controls poster="/p.jpg"></video></body></html>"#,
    );
    let res = analyse(&http, &obs);
    assert!(
        res.findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_VIDEO_OBJECT_SCHEMA)
    );

    let (ok_http, ok_obs) = http_with_html(
        r#"<html><head><script type="application/ld+json">{"@type":"VideoObject","name":"Demo"}</script></head><body><video src="/demo.mp4" controls></video></body></html>"#,
    );
    let ok_res = analyse(&ok_http, &ok_obs);
    assert!(
        !ok_res
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == RULE_VIDEO_OBJECT_SCHEMA)
    );
}
