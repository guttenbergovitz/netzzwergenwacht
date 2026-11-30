use super::*;
use crate::analysis::document::DocumentObservations;
use crate::domain::{HttpHeader, Measurement, MeasurementUnit};

fn http_with(headers: Vec<(&str, &str)>, body: &str) -> HttpEvidence {
    HttpEvidence {
        final_url: "https://example.com/".to_owned(),
        status_code: 200,
        redirect_chain: Vec::new(),
        headers: headers
            .into_iter()
            .map(|(name, value)| HttpHeader {
                name: name.to_owned(),
                value: value.to_owned(),
            })
            .collect(),
        elapsed_ms: Measurement::Measured {
            value: 10,
            unit: MeasurementUnit::Milliseconds,
        },
        body_bytes: body.len(),
        body_truncated: false,
        body_text: body.to_owned(),
    }
}

fn find<'a>(matches: &'a [TechnologyMatch], tech: &str) -> &'a TechnologyMatch {
    matches
        .iter()
        .find(|m| m.technology == tech)
        .unwrap_or_else(|| panic!("technology {tech} not detected in {matches:?}"))
}

#[test]
fn detects_wordpress_from_generator_paths_and_headers() {
    let http = http_with(
        vec![
            ("x-redirect-by", "WordPress"),
            ("content-type", "text/html"),
        ],
        "",
    );
    let obs = DocumentObservations::from_html(
        r#"<html><head>
            <meta name="generator" content="WordPress 6.5">
            <script src="/wp-content/themes/x/main.js"></script>
            <link rel="stylesheet" href="/wp-content/themes/x/style.css">
            </head><body></body></html>"#,
    );

    let matches = detect(Some(&http), Some(&obs));
    let wp = find(&matches, "WordPress");
    assert_eq!(wp.category, TechnologyCategory::Cms);
    assert_eq!(wp.confidence, Confidence::High);
    assert!(wp.signals.len() >= 4, "signals: {:?}", wp.signals);
    assert!(
        wp.signals
            .iter()
            .any(|s| s.source == SignalSource::MetaGenerator)
    );
    assert!(
        wp.signals
            .iter()
            .any(|s| s.source == SignalSource::ResponseHeader)
    );
}

#[test]
fn detects_cloudflare_from_headers_without_document() {
    let http = http_with(vec![("cf-ray", "8abc123WAW"), ("server", "cloudflare")], "");
    let matches = detect(Some(&http), None);
    let cf = find(&matches, "Cloudflare");
    assert_eq!(cf.confidence, Confidence::High);
    assert_eq!(cf.signals.len(), 2);
}

#[test]
fn matches_cookie_name_prefixes() {
    let http = http_with(
        vec![
            ("set-cookie", "wordpress_logged_in_1=xyz; Path=/; HttpOnly"),
            ("set-cookie", "woocommerce_cart_hash=abc; Path=/"),
            ("set-cookie", "sessionid=def; Path=/"),
        ],
        "",
    );
    let matches = detect(Some(&http), None);
    assert_eq!(find(&matches, "WordPress").confidence, Confidence::Medium);
    assert_eq!(find(&matches, "WooCommerce").confidence, Confidence::Medium);
    assert_eq!(find(&matches, "Django").confidence, Confidence::Low);
    assert!(!matches.iter().any(|m| m.technology == "Drupal"));
}

#[test]
fn detects_script_origin_signatures() {
    let obs = DocumentObservations::from_html(
        r#"<html><head>
            <script src="/_next/static/chunks/main.js"></script>
            <script src="https://cdn.shopify.com/s/files/1/0001/x.js"></script>
            <script src="https://www.googletagmanager.com/gtm.js?id=GTM-1"></script>
            <script src="/matomo.js"></script>
            </head><body></body></html>"#,
    );
    let matches = detect(None, Some(&obs));
    assert_eq!(find(&matches, "Next.js").confidence, Confidence::High);
    assert_eq!(find(&matches, "Shopify").confidence, Confidence::High);
    assert_eq!(
        find(&matches, "Google Tag Manager").confidence,
        Confidence::High
    );
    assert_eq!(find(&matches, "Matomo").confidence, Confidence::Low);
}

#[test]
fn matching_is_case_insensitive() {
    let http = http_with(vec![("X-Powered-By", "Php/8.2.4")], "");
    let obs = DocumentObservations::from_html(
        r#"<html><head><meta name="generator" content="WORDPRESS 6.5"></head><body></body></html>"#,
    );
    let matches = detect(Some(&http), Some(&obs));
    assert_eq!(find(&matches, "PHP").confidence, Confidence::Medium);
    assert_eq!(find(&matches, "WordPress").confidence, Confidence::High);
}

#[test]
fn confidence_is_highest_matched_signal() {
    let cache_only = http_with(vec![("x-drupal-cache", "HIT")], "");
    let matches = detect(Some(&cache_only), None);
    assert_eq!(find(&matches, "Drupal").confidence, Confidence::Medium);

    let obs = DocumentObservations::from_html(
        r#"<html><head><meta name="generator" content="Drupal 10"></head><body></body></html>"#,
    );
    let matches = detect(Some(&cache_only), Some(&obs));
    let drupal = find(&matches, "Drupal");
    assert_eq!(drupal.confidence, Confidence::High);
    assert_eq!(drupal.signals.len(), 2);
}

#[test]
fn detects_analytics_and_consent_platform_signatures() {
    let obs = DocumentObservations::from_html(
        r#"<html><head>
            <script src="https://plausible.io/js/script.js"></script>
            <script src="https://www.clarity.ms/tag/abcdef"></script>
            <script src="https://cdn.cookielaw.org/consent/ot.js"></script>
            <script src="https://sdk.didomi.io/sdk.js"></script>
            </head><body></body></html>"#,
    );
    let matches = detect(None, Some(&obs));
    assert_eq!(find(&matches, "Plausible").confidence, Confidence::Medium);
    assert_eq!(
        find(&matches, "Microsoft Clarity").confidence,
        Confidence::Medium
    );
    let onetrust = find(&matches, "OneTrust");
    assert_eq!(onetrust.category, TechnologyCategory::Consent);
    assert_eq!(onetrust.confidence, Confidence::High);
    let didomi = find(&matches, "Didomi");
    assert_eq!(didomi.category, TechnologyCategory::Consent);
}

#[test]
fn no_signals_produce_passed_check_without_findings() {
    let http = http_with(vec![("content-type", "text/html")], "");
    let obs = DocumentObservations::from_html("<html><body><p>hi</p></body></html>");
    let result = analyse(Some(&http), Some(&obs));
    assert!(
        result.findings.is_empty(),
        "unexpected findings: {:?}",
        result.findings
    );
    assert!(
        matches!(result.checks.first(), Some(CheckStatus::Passed { rule_id, .. }) if rule_id.as_str() == RULE_INVENTORY)
    );
}

#[test]
fn unavailable_http_skips_rule_without_claims() {
    let result = analyse(None, None);
    assert!(
        result.findings.is_empty(),
        "unexpected findings without HTTP evidence: {:?}",
        result.findings
    );
    match result.checks.first() {
        Some(CheckStatus::Skipped {
            rule_id, reason, ..
        }) => {
            assert_eq!(rule_id.as_str(), RULE_INVENTORY);
            assert!(reason.contains("HTTP"));
        }
        other => panic!("expected skipped check, got {other:?}"),
    }
}

#[test]
fn analyse_emits_info_findings_with_traced_evidence() {
    let http = http_with(vec![("cf-ray", "8abc123WAW")], "");
    let obs = DocumentObservations::from_html(
        r#"<html><head><meta name="generator" content="WordPress 6.5"></head><body></body></html>"#,
    );
    let result = analyse(Some(&http), Some(&obs));
    assert_eq!(result.findings.len(), 2);
    for finding in &result.findings {
        assert_eq!(finding.severity, Severity::Info);
        assert_eq!(finding.kind, FindingKind::Heuristic);
        assert_eq!(finding.category, FindingCategory::Semantics);
        assert_eq!(finding.evidence_level, EvidenceLevel::Source);
        assert!(
            !finding.evidence_refs.is_empty(),
            "finding {} missing evidence refs",
            finding.rule_id.as_str()
        );
        assert!(finding.title.starts_with("Technology observed:"));
    }
}

#[test]
fn detects_wafs_cdns_cms_and_frontend_frameworks() {
    let html = r#"<!doctype html>
<html>
  <head>
<meta name="generator" content="Ghost 5.80">
<script src="/_nuxt/entry.js"></script>
  </head>
  <body>
<div id="__nuxt" ng-version="18.0.0" data-v-1234abcd>
  <script id="__NEXT_DATA__" type="application/json">{}</script>
</div>
  </body>
</html>"#;
    let http = http_with(
        vec![
            ("x-amzn-waf-action", "ALLOW"),
            ("x-amz-cf-id", "abc123"),
            ("set-cookie", "__cf_bm=tok; Path=/; HttpOnly"),
        ],
        html,
    );
    let obs = DocumentObservations::from_html(html);
    let matches = detect(Some(&http), Some(&obs));

    let aws_waf = find(&matches, "AWS WAF");
    assert_eq!(aws_waf.category, TechnologyCategory::Waf);

    let cf_waf = find(&matches, "Cloudflare WAF");
    assert_eq!(cf_waf.category, TechnologyCategory::Waf);

    let cloudfront = find(&matches, "AWS CloudFront");
    assert_eq!(cloudfront.category, TechnologyCategory::Cdn);

    let ghost = find(&matches, "Ghost");
    assert_eq!(ghost.category, TechnologyCategory::Cms);

    assert_eq!(
        find(&matches, "Nuxt.js").category,
        TechnologyCategory::Framework
    );
    assert_eq!(
        find(&matches, "Next.js").category,
        TechnologyCategory::Framework
    );

    let angular = find(&matches, "Angular");
    assert_eq!(angular.category, TechnologyCategory::Framework);

    let vue = find(&matches, "Vue.js");
    assert_eq!(vue.category, TechnologyCategory::Framework);
}
