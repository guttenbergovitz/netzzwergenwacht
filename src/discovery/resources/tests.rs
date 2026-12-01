use super::*;

fn target(raw: &str) -> AuditTarget {
    AuditTarget::parse(raw, TargetPolicy::PublicOnly).expect("target")
}

fn observations() -> DocumentObservations {
    DocumentObservations::from_html(
        r#"<html><head>
            <link rel="stylesheet" href="/site.css">
            <script src="/app.js"></script>
            <script>inline()</script>
        </head><body>
            <img src="picture.png" alt="Picture">
            <img src="https://cdn.example.net/lib.js" alt="External">
            <img src="data:image/png;base64,AAAA" alt="Inline">
        </body></html>"#,
    )
}

#[test]
fn resolves_relative_references_and_counts_external_ones() {
    let base = target("https://example.org/docs/guide");
    let (references, external) =
        discover_page_resources(&base, &observations(), TargetPolicy::PublicOnly);
    assert_eq!(
        external, 1,
        "the CDN reference must be counted, not fetched"
    );
    let urls: Vec<&str> = references.iter().map(|r| r.url.as_str()).collect();
    // Scripts are collected before stylesheets, so discovery order follows the element family.
    assert_eq!(
        urls,
        vec![
            "https://example.org/app.js",
            "https://example.org/site.css",
            "https://example.org/docs/picture.png",
        ]
    );
    assert_eq!(references[0].kind, ResourceKind::Script);
    assert_eq!(references[1].kind, ResourceKind::Stylesheet);
    assert_eq!(references[2].kind, ResourceKind::Image);
}

#[test]
fn the_same_url_is_reported_once() {
    let base = target("https://example.org/");
    let obs = DocumentObservations::from_html(
        r#"<html><head><script src="/bundle.js"></script></head>
        <body><img src="/bundle.js" alt="Same URL twice"></body></html>"#,
    );
    let (references, _) = discover_page_resources(&base, &obs, TargetPolicy::PublicOnly);
    assert_eq!(references.len(), 1);
    assert_eq!(references[0].kind, ResourceKind::Script);
}

#[test]
fn inline_and_empty_references_are_ignored() {
    let base = target("https://example.org/");
    let obs = DocumentObservations::from_html(
        r#"<html><body><img src="" alt="Empty"><img alt="Missing"></body></html>"#,
    );
    let (references, external) = discover_page_resources(&base, &obs, TargetPolicy::PublicOnly);
    assert_eq!(references.len(), 0);
    assert_eq!(external, 0);
}

#[test]
fn discovers_preloaded_fonts_and_flags_deep_resource_issues() {
    let base = target("https://example.org/");
    let obs = DocumentObservations::from_html(
        r#"<html><head>
            <link rel="preload" as="font" href="/fonts/inter.ttf" crossorigin>
        </head><body></body></html>"#,
    );
    let (references, _) = discover_page_resources(&base, &obs, TargetPolicy::PublicOnly);
    assert_eq!(references.len(), 1);
    assert_eq!(references[0].kind, ResourceKind::Font);

    let resources = vec![
        ResourceObservation {
            url: "https://example.org/app.js".to_owned(),
            kind: ResourceKind::Script,
            status: ResourceStatus::Fetched,
            http_status: Some(200),
            content_type: Some("text/plain".to_owned()),
            content_encoding: None,
            byte_len: Some(300_000),
            cache_control: Some("no-cache".to_owned()),
            etag_present: Some(false),
            last_modified_present: Some(false),
            truncated: false,
            error: None,
            content_signals: None,
            content_hash: None,
            sniffed_mime: None,
            image_dimensions: None,
        },
        ResourceObservation {
            url: "https://example.org/fonts/inter.ttf".to_owned(),
            kind: ResourceKind::Font,
            status: ResourceStatus::Fetched,
            http_status: Some(200),
            content_type: Some("font/ttf".to_owned()),
            content_encoding: None,
            byte_len: Some(45_000),
            cache_control: Some("public, max-age=31536000, immutable".to_owned()),
            etag_present: Some(true),
            last_modified_present: Some(false),
            truncated: false,
            error: None,
            content_signals: None,
            content_hash: None,
            sniffed_mime: None,
            image_dimensions: None,
        },
    ];
    let edges = vec![PageResourceEdge {
        page_url: "https://example.org/".to_owned(),
        resource_url: "https://example.org/app.js".to_owned(),
        kind: ResourceKind::Script,
    }];

    let res = analyse_resource_observations(&resources, &edges);
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_RESOURCE_CONTENT_TYPE), "{ids:?}");
    assert!(ids.contains(&RULE_RESOURCE_UNCOMPRESSED), "{ids:?}");
    assert!(ids.contains(&RULE_RESOURCE_OVERSIZED), "{ids:?}");
    assert!(ids.contains(&RULE_RESOURCE_LEGACY_FORMAT), "{ids:?}");
    assert!(ids.contains(&RULE_RESOURCE_WEAK_CACHING), "{ids:?}");
}

#[test]
fn incomplete_resource_coverage_does_not_emit_passed() {
    let clean = ResourceObservation {
        url: "https://example.org/app.js".to_owned(),
        kind: ResourceKind::Script,
        status: ResourceStatus::Fetched,
        http_status: Some(200),
        content_type: Some("application/javascript".to_owned()),
        content_encoding: Some("br".to_owned()),
        byte_len: Some(20_000),
        cache_control: Some("public, max-age=31536000".to_owned()),
        etag_present: Some(true),
        last_modified_present: Some(false),
        truncated: false,
        error: None,
        content_signals: None,
        content_hash: None,
        sniffed_mime: None,
        image_dimensions: None,
    };
    let skipped = ResourceObservation::skipped(
        &ResourceRef {
            url: target("https://example.org/other.css"),
            kind: ResourceKind::Stylesheet,
        },
        ResourceStatus::SkippedBudget,
    );

    let res = analyse_resource_observations_with_coverage(&[clean, skipped], &[], false);
    assert_eq!(res.findings.len(), 0);
    assert!(
        res.checks
            .iter()
            .all(|c| matches!(c, crate::domain::CheckStatus::Skipped { .. })),
        "incomplete coverage must never emit Passed: {:?}",
        res.checks
    );
}

#[test]
fn inspects_js_and_css_content_for_minification_source_maps_and_font_display() {
    let js_sample = format!(
        "{}\n//# sourceMappingURL=app.js.map\n",
        "const x = 1;\n".repeat(60)
    );
    let js_signals = inspect_text_resource(ResourceKind::Script, 15_000, &js_sample, true);
    assert!(js_signals.unminified);
    assert!(js_signals.has_source_map_ref);
    assert!(!js_signals.missing_font_display);

    let css_sample = "@font-face { font-family: 'Inter'; src: url('/inter.woff2'); }";
    let css_signals = inspect_text_resource(ResourceKind::Stylesheet, 2_000, css_sample, true);
    assert!(css_signals.missing_font_display);
    assert!(!css_signals.unminified);

    let res = analyse_resource_observations(
        &[
            ResourceObservation {
                url: "https://example.org/app.js".to_owned(),
                kind: ResourceKind::Script,
                status: ResourceStatus::Fetched,
                http_status: Some(200),
                content_type: Some("application/javascript".to_owned()),
                content_encoding: Some("br".to_owned()),
                byte_len: Some(15_000),
                cache_control: Some("public, max-age=31536000".to_owned()),
                etag_present: Some(true),
                last_modified_present: Some(false),
                truncated: false,
                error: None,
                content_signals: Some(js_signals),
                content_hash: None,
                sniffed_mime: None,
                image_dimensions: None,
            },
            ResourceObservation {
                url: "https://example.org/fonts.css".to_owned(),
                kind: ResourceKind::Stylesheet,
                status: ResourceStatus::Fetched,
                http_status: Some(200),
                content_type: Some("text/css".to_owned()),
                content_encoding: Some("br".to_owned()),
                byte_len: Some(2_000),
                cache_control: Some("public, max-age=31536000".to_owned()),
                etag_present: Some(true),
                last_modified_present: Some(false),
                truncated: false,
                error: None,
                content_signals: Some(css_signals),
                content_hash: None,
                sniffed_mime: None,
                image_dimensions: None,
            },
        ],
        &[],
    );
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_RESOURCE_UNMINIFIED), "{ids:?}");
    assert!(ids.contains(&RULE_RESOURCE_SOURCE_MAP), "{ids:?}");
    assert!(ids.contains(&RULE_RESOURCE_FONT_DISPLAY), "{ids:?}");
}

#[test]
fn discovers_srcset_manifest_and_css_import_and_font_dependencies() {
    let base = target("https://example.org/");
    let obs = DocumentObservations::from_html(
        r#"<html><head>
            <link rel="manifest" href="/app.webmanifest">
        </head><body>
            <picture>
                <source srcset="/hero.avif 1x, /hero@2x.avif 2x">
                <img src="/hero.jpg" srcset="/hero-sm.jpg 480w, /hero-lg.jpg 1200w" alt="Hero">
            </picture>
        </body></html>"#,
    );
    let (refs, _) = discover_page_resources(&base, &obs, TargetPolicy::PublicOnly);
    let urls: Vec<&str> = refs.iter().map(|r| r.url.as_str()).collect();
    assert!(urls.contains(&"https://example.org/app.webmanifest"));
    assert!(urls.contains(&"https://example.org/hero-sm.jpg"));
    assert!(urls.contains(&"https://example.org/hero@2x.avif"));

    let css_url = target("https://example.org/styles/main.css");
    let css = r#"
        @import "./tokens.css";
        @font-face {
            font-family: "Inter";
            src: url("/fonts/inter.woff2") format("woff2"), url("https://cdn.other.example/x.woff2");
        }
    "#;
    let deps = discover_css_dependencies(&css_url, css, TargetPolicy::PublicOnly);
    assert_eq!(deps.len(), 2, "{deps:?}");
    assert_eq!(
        deps[0].url.as_str(),
        "https://example.org/styles/tokens.css"
    );
    assert_eq!(deps[0].kind, ResourceKind::Stylesheet);
    assert_eq!(
        deps[1].url.as_str(),
        "https://example.org/fonts/inter.woff2"
    );
    assert_eq!(deps[1].kind, ResourceKind::Font);
}

#[test]
fn sniffs_binary_formats_detects_duplicates_and_exposed_source_maps() {
    let jpeg_mime = crate::collection::sniff_binary_mime(&[0xFF, 0xD8, 0xFF, 0xE0]);
    assert_eq!(jpeg_mime, Some("image/jpeg"));
    let woff2_mime = crate::collection::sniff_binary_mime(b"wOF2\x00\x01\x00\x00");
    assert_eq!(woff2_mime, Some("font/woff2"));

    let js_url = target("https://example.org/assets/app.js");
    let map_url = extract_source_map_url(
        &js_url,
        "console.log(1);\n//# sourceMappingURL=app.js.map\n",
        TargetPolicy::PublicOnly,
    )
    .expect("resolved map url");
    assert_eq!(map_url.as_str(), "https://example.org/assets/app.js.map");

    let res = analyse_resource_observations(
        &[
            ResourceObservation {
                url: "https://example.org/a.jpg".to_owned(),
                kind: ResourceKind::Image,
                status: ResourceStatus::Fetched,
                http_status: Some(200),
                content_type: Some("application/octet-stream".to_owned()),
                content_encoding: None,
                byte_len: Some(30_000),
                cache_control: Some("public, max-age=31536000".to_owned()),
                etag_present: Some(true),
                last_modified_present: Some(false),
                truncated: false,
                error: None,
                content_signals: None,
                content_hash: Some(0xDEAD_BEEF),
                sniffed_mime: Some("image/jpeg".to_owned()),
                image_dimensions: None,
            },
            ResourceObservation {
                url: "https://example.org/b.jpg".to_owned(),
                kind: ResourceKind::Image,
                status: ResourceStatus::Fetched,
                http_status: Some(200),
                content_type: Some("image/jpeg".to_owned()),
                content_encoding: None,
                byte_len: Some(30_000),
                cache_control: Some("public, max-age=31536000".to_owned()),
                etag_present: Some(true),
                last_modified_present: Some(false),
                truncated: false,
                error: None,
                content_signals: None,
                content_hash: Some(0xDEAD_BEEF),
                sniffed_mime: Some("image/jpeg".to_owned()),
                image_dimensions: None,
            },
            ResourceObservation {
                url: "https://example.org/assets/app.js".to_owned(),
                kind: ResourceKind::Script,
                status: ResourceStatus::Fetched,
                http_status: Some(200),
                content_type: Some("application/javascript".to_owned()),
                content_encoding: Some("br".to_owned()),
                byte_len: Some(5_000),
                cache_control: Some("public, max-age=31536000".to_owned()),
                etag_present: Some(true),
                last_modified_present: Some(false),
                truncated: false,
                error: None,
                content_signals: Some(ResourceContentSignals {
                    unminified: false,
                    has_source_map_ref: true,
                    source_map_exposed: Some(true),
                    missing_font_display: false,
                    unbalanced_braces: false,
                    sample_complete: true,
                }),
                content_hash: Some(0x1234),
                sniffed_mime: None,
                image_dimensions: None,
            },
        ],
        &[],
    );
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_RESOURCE_LEGACY_FORMAT), "{ids:?}");
    assert!(ids.contains(&RULE_RESOURCE_DUPLICATE), "{ids:?}");
    assert!(ids.contains(&RULE_RESOURCE_SOURCE_MAP_EXPOSED), "{ids:?}");
}

#[test]
fn discovers_es_module_js_dependencies_and_ignores_bare_specifiers() {
    let js_url = AuditTarget::parse(
        "https://example.com/assets/app.js",
        TargetPolicy::PublicOnly,
    )
    .unwrap();
    let js = r#"
import React from 'react';
import { init } from './chunks/init.js';
export { helper } from "../shared/helper.js";
import '/assets/polyfill.js';
const lazy = () => import('./lazy-widget.js');
const ext = () => import('https://cdn.other.example/mod.js');
"#;
    let deps = discover_js_dependencies(&js_url, js, TargetPolicy::PublicOnly);
    let urls: Vec<&str> = deps.iter().map(|d| d.url.as_str()).collect();
    assert_eq!(
        urls,
        vec![
            "https://example.com/assets/chunks/init.js",
            "https://example.com/shared/helper.js",
            "https://example.com/assets/polyfill.js",
            "https://example.com/assets/lazy-widget.js",
        ]
    );
    assert!(deps.iter().all(|d| d.kind == ResourceKind::Script));
}

#[test]
fn detects_unbalanced_css_braces_while_ignoring_strings_and_comments() {
    assert!(!has_unbalanced_css_braces(
        r#"/* { unclosed in comment */ .a::before { content: "}"; color: red; }"#
    ));
    assert!(has_unbalanced_css_braces(".a { color: red;"));
    assert!(has_unbalanced_css_braces(".a { color: red; }}"));
}

#[test]
fn flags_oversized_image_dimensions_and_css_syntax_errors() {
    let res = analyse_resource_observations(
        &[
            ResourceObservation {
                url: "https://example.com/hero.png".to_owned(),
                kind: ResourceKind::Image,
                status: ResourceStatus::Fetched,
                http_status: Some(200),
                content_type: Some("image/webp".to_owned()),
                byte_len: Some(200_000),
                cache_control: Some("public, max-age=31536000".to_owned()),
                image_dimensions: Some((4000, 3000)),
                ..ResourceObservation::default()
            },
            ResourceObservation {
                url: "https://example.com/broken.css".to_owned(),
                kind: ResourceKind::Stylesheet,
                status: ResourceStatus::Fetched,
                http_status: Some(200),
                content_type: Some("text/css".to_owned()),
                byte_len: Some(1200),
                cache_control: Some("public, max-age=31536000".to_owned()),
                content_signals: Some(ResourceContentSignals {
                    unbalanced_braces: true,
                    sample_complete: true,
                    ..ResourceContentSignals::default()
                }),
                ..ResourceObservation::default()
            },
        ],
        &[],
    );
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_RESOURCE_IMAGE_DIMENSIONS), "{ids:?}");
    assert!(ids.contains(&RULE_RESOURCE_CSS_SYNTAX), "{ids:?}");
}

#[test]
fn discovers_es_module_dependencies_in_minified_bundles() {
    let js_url = AuditTarget::parse(
        "https://example.com/assets/app.js",
        TargetPolicy::PublicOnly,
    )
    .unwrap();
    // Production bundles put every statement on one line and drop optional spaces.
    let js = r#"import{a as b}from"./chunk-a.js";import c from'./chunk-b.js';export*from"./chunk-c.js";import"./side.js";const d=()=>import("./lazy.js");const e="import fake from './not-code.js'";"#;
    let deps = discover_js_dependencies(&js_url, js, TargetPolicy::PublicOnly);
    let urls: Vec<&str> = deps.iter().map(|d| d.url.as_str()).collect();
    for expected in [
        "https://example.com/assets/chunk-a.js",
        "https://example.com/assets/chunk-b.js",
        "https://example.com/assets/chunk-c.js",
        "https://example.com/assets/side.js",
        "https://example.com/assets/lazy.js",
    ] {
        assert!(urls.contains(&expected), "missing {expected}: {urls:?}");
    }
}

#[test]
fn ignores_import_lookalikes_in_comments_and_member_names() {
    let js_url = AuditTarget::parse(
        "https://example.com/assets/app.js",
        TargetPolicy::PublicOnly,
    )
    .unwrap();
    let js = "// import a from './commented.js'\n/* import('./block.js') */\nconst u = import.meta.url; loader.import('./member.js'); reimport('./ident.js');\nimport real from './real.js';";
    let deps = discover_js_dependencies(&js_url, js, TargetPolicy::PublicOnly);
    let urls: Vec<&str> = deps.iter().map(|d| d.url.as_str()).collect();
    assert_eq!(urls, vec!["https://example.com/assets/real.js"]);
}

#[test]
fn truncated_css_sample_proves_extra_braces_but_not_open_blocks_or_missing_descriptors() {
    let open = "@font-face { font-family: Brand; src: url(a.woff2);";
    let partial = inspect_text_resource(ResourceKind::Stylesheet, 200_000, open, false);
    assert!(
        !partial.unbalanced_braces,
        "an open block may close after the sample"
    );
    assert!(
        !partial.missing_font_display,
        "the descriptor may follow after the sample"
    );
    assert!(!partial.sample_complete);
    let whole = inspect_text_resource(ResourceKind::Stylesheet, 60, open, true);
    assert!(whole.unbalanced_braces && whole.missing_font_display);
    let extra = inspect_text_resource(ResourceKind::Stylesheet, 200_000, "a { } }", false);
    assert!(
        extra.unbalanced_braces,
        "an extra closing brace is wrong wherever the sample ends"
    );
}

#[test]
fn whole_file_rules_do_not_pass_when_a_stylesheet_sample_is_truncated() {
    use crate::domain::CheckStatus;

    let css = ResourceObservation {
        url: "https://example.org/assets/site.css".to_owned(),
        kind: ResourceKind::Stylesheet,
        status: ResourceStatus::Fetched,
        http_status: Some(200),
        content_type: Some("text/css".to_owned()),
        content_encoding: Some("gzip".to_owned()),
        byte_len: Some(300_000),
        cache_control: Some("public, max-age=31536000".to_owned()),
        etag_present: Some(true),
        last_modified_present: Some(false),
        truncated: false,
        error: None,
        content_signals: Some(inspect_text_resource(
            ResourceKind::Stylesheet,
            300_000,
            "body { color: red; } .open {",
            false,
        )),
        content_hash: Some(1),
        sniffed_mime: None,
        image_dimensions: None,
    };
    let result = analyse_resource_observations_with_coverage(&[css], &[], true);
    let status = |rule: &str| {
        result
            .checks
            .iter()
            .find(|c| match c {
                CheckStatus::Passed { rule_id, .. }
                | CheckStatus::Failed { rule_id, .. }
                | CheckStatus::Skipped { rule_id, .. }
                | CheckStatus::Unavailable { rule_id, .. } => rule_id.as_str() == rule,
            })
            .cloned()
            .expect("rule evaluated")
    };
    for rule in [
        RULE_RESOURCE_CSS_SYNTAX,
        RULE_RESOURCE_FONT_DISPLAY,
        RULE_RESOURCE_SOURCE_MAP,
    ] {
        assert!(
            matches!(status(rule), CheckStatus::Skipped { .. }),
            "{rule} must not pass on a truncated sample: {:?}",
            status(rule)
        );
    }
    assert!(matches!(
        status(RULE_RESOURCE_CONTENT_TYPE),
        CheckStatus::Passed { .. }
    ));
}
