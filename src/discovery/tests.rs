use super::fixes::{FixScope, group_fixes_by_component};
use super::sitemap_seeding::{parse_robots_sitemaps, parse_sitemap_index_urls, parse_sitemap_urls};
use super::*;
use crate::domain::CollectorOutcome;

use crate::domain::{EvidenceSnapshot, HttpEvidence, HttpHeader, Measurement, MeasurementUnit};

#[test]
fn discovers_same_origin_links_and_filters_external_and_fragments() {
    let base = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let html = r##"
        <html><body>
            <a href="/about#team">About</a>
            <a href="/about">About dup</a>
            <a href="https://example.org/contact">Contact</a>
            <a href="https://other.example.com/offsite">Offsite</a>
            <a href="mailto:info@example.org">Email</a>
            <a href="#top">Top</a>
        </body></html>
    "##;
    let obs = DocumentObservations::from_html(html);
    let links = discover_same_origin_links(&base, &obs, TargetPolicy::PublicOnly);
    let strs: Vec<&str> = links.iter().map(AuditTarget::as_str).collect();
    assert_eq!(
        strs,
        vec!["https://example.org/about", "https://example.org/contact"]
    );
}

#[test]
fn rejects_cross_scheme_and_cross_port_scope_escapes() {
    let base = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let html = r#"
        <html><body>
            <a href="http://example.org/downgrade">HTTP downgrade</a>
            <a href="https://example.org:8443/admin">Alternate port</a>
            <a href="https://example.org/valid">Valid same origin</a>
        </body></html>
    "#;
    let obs = DocumentObservations::from_html(html);
    let links = discover_same_origin_links(&base, &obs, TargetPolicy::PublicOnly);
    let strs: Vec<&str> = links.iter().map(AuditTarget::as_str).collect();
    assert_eq!(strs, vec!["https://example.org/valid"]);
}

#[test]
fn classifies_representative_page_types() {
    let home = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let login = AuditTarget::parse("https://example.org/login", TargetPolicy::PublicOnly).unwrap();
    let privacy =
        AuditTarget::parse("https://example.org/privacy", TargetPolicy::PublicOnly).unwrap();
    let empty_obs = DocumentObservations::from_html("<html><body></body></html>");

    assert_eq!(classify_page(&home, &empty_obs), PageType::Homepage);
    assert_eq!(classify_page(&login, &empty_obs), PageType::Auth);
    assert_eq!(classify_page(&privacy, &empty_obs), PageType::Legal);
}

#[test]
fn clusters_recurring_findings_across_pages_into_systemic_issues() {
    let make_page_report = |url: &str| {
        let target = AuditTarget::parse(url, TargetPolicy::PublicOnly).unwrap();
        let html = "<html><body><h1>Hi</h1><img src='/logo.png'></body></html>";
        let snap = EvidenceSnapshot {
            target: target.clone(),
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Captured {
                data: HttpEvidence {
                    final_url: url.to_owned(),
                    status_code: 200,
                    redirect_chain: Vec::new(),
                    headers: vec![HttpHeader {
                        name: "content-type".to_owned(),
                        value: "text/html".to_owned(),
                    }],
                    elapsed_ms: Measurement::Measured {
                        value: 15,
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
        (target, PageType::Unknown, crate::analysis::run_all(&snap))
    };

    let reports = vec![
        make_page_report("http://example.org/"),
        make_page_report("http://example.org/about"),
        make_page_report("http://example.org/pricing"),
    ];
    let clusters = cluster_systemic_issues(&reports);
    let alt_cluster = clusters
        .iter()
        .find(|c| c.rule_id.as_str() == "a11y.images.alt")
        .unwrap();
    assert_eq!(alt_cluster.affected_urls.len(), 3);
    assert_eq!(alt_cluster.recurrence_confidence, Confidence::High);
    assert_eq!(alt_cluster.shared_cause_confidence, Confidence::Low);
}

#[test]
fn parses_sitemap_and_prioritises_journey_pages_before_legal() {
    let base = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let xml = r"
        <urlset>
            <url><loc>https://example.org/privacy</loc></url>
            <url><loc>https://other.example.com/offsite</loc></url>
            <url><loc>https://example.org/checkout</loc></url>
            <url><loc>https://example.org/blog</loc></url>
        </urlset>
    ";
    let parsed = parse_sitemap_urls(xml, &base, TargetPolicy::PublicOnly);
    assert_eq!(parsed.len(), 3);
    let ordered = prioritise_representative_urls(parsed);
    let paths: Vec<&str> = ordered.iter().map(AuditTarget::as_str).collect();
    assert_eq!(
        paths,
        vec![
            "https://example.org/checkout",
            "https://example.org/blog",
            "https://example.org/privacy",
        ]
    );
}

#[test]
fn parses_sitemap_index_and_detects_locales_and_templates() {
    let base = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let index_xml = r"
        <sitemapindex>
            <sitemap><loc>https://example.org/sitemap-en.xml</loc></sitemap>
            <sitemap><loc>https://other.example.com/sitemap.xml</loc></sitemap>
        </sitemapindex>
    ";
    assert_eq!(
        parse_sitemap_urls(index_xml, &base, TargetPolicy::PublicOnly),
        Vec::<AuditTarget>::new()
    );
    let children = parse_sitemap_index_urls(index_xml, &base, TargetPolicy::PublicOnly);
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].as_str(), "https://example.org/sitemap-en.xml");

    let gb = AuditTarget::parse(
        "https://example.org/en-gb/products",
        TargetPolicy::PublicOnly,
    )
    .unwrap();
    let us = AuditTarget::parse(
        "https://example.org/en-us/products",
        TargetPolicy::PublicOnly,
    )
    .unwrap();
    assert_eq!(detect_locale(&gb, None).unwrap().tag, "en-GB");
    assert_eq!(detect_locale(&us, None).unwrap().tag, "en-US");

    let p1 = DocumentObservations::from_html(
        "<html lang=\"de\"><body><main><h1>Widget A</h1><p>19.99</p></main></body></html>",
    );
    let p2 = DocumentObservations::from_html(
        "<html lang=\"de\"><body><main><h1>Widget B</h1><p>49.00</p></main></body></html>",
    );
    let form = DocumentObservations::from_html(
        "<html><body><main><h1>Login</h1><form><input name=\"u\"></form></main></body></html>",
    );
    assert_eq!(template_fingerprint(&p1), template_fingerprint(&p2));
    assert_ne!(template_fingerprint(&p1), template_fingerprint(&form));

    let entity_xml = r"
        <urlset>
            <url><loc>https://example.org/search?a=1&amp;b=2</loc></url>
            <url><loc><![CDATA[https://example.org/cdata?x=1&y=2]]></loc></url>
            <url><location>https://example.org/ignored</location></url>
        </urlset>
    ";
    let decoded = parse_sitemap_urls(entity_xml, &base, TargetPolicy::PublicOnly);
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].as_str(), "https://example.org/search?a=1&b=2");
    assert_eq!(decoded[1].as_str(), "https://example.org/cdata?x=1&y=2");
}

#[test]
fn parses_robots_sitemaps_same_origin_only() {
    let base = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let robots = "\
        User-agent: *\n\
        Disallow: /admin\n\
        Sitemap: https://example.org/sitemap-custom.xml\n\
        Sitemap: https://evil.example.com/sitemap.xml\n";
    let sitemaps = parse_robots_sitemaps(robots, &base, TargetPolicy::PublicOnly);
    assert_eq!(sitemaps.len(), 1);
    assert_eq!(
        sitemaps[0].as_str(),
        "https://example.org/sitemap-custom.xml"
    );
}

#[test]
fn groups_fixes_by_component_signature_and_site_wide_scope() {
    let seed = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).expect("seed");
    let shared_ref = vec![EvidenceRef::new(
        crate::domain::EvidenceSource::HttpBody,
        "missing_alt=/img/shared-banner.png",
    )];
    let make_pf = |rule: &str, title: &str, sev: Severity, refs: Vec<EvidenceRef>| PageFinding {
        rule_id: RuleId::new(rule.to_owned()),
        dwarf_id: DwarfId::Zugaenglichkeits,
        severity: sev,
        confidence: Confidence::High,
        title: title.to_owned(),
        summary: "s".to_owned(),
        remediation: None,
        evidence_refs: refs,
        fingerprint: crate::domain::FindingFingerprint::default(),
    };
    let summary = CrawlSummary {
        seed,
        pages: Vec::new(),
        systemic_issues: Vec::new(),
        budget_exhausted: false,
        graph_results: vec![AnalyserResult {
            dwarf_id: DwarfId::Such,
            findings: vec![crate::domain::Finding {
                fingerprint: crate::domain::FindingFingerprint::default(),
                rule_id: RuleId::new("site.seo.missing_meta_description_pattern"),
                category: crate::domain::FindingCategory::Seo,
                evidence_level: crate::domain::EvidenceLevel::Source,
                kind: crate::domain::FindingKind::Deterministic,
                severity: Severity::Medium,
                confidence: Confidence::High,
                title: "Missing meta desc pattern".to_owned(),
                summary: "s".to_owned(),
                evidence_refs: Vec::new(),
                remediation: None,
            }],
            checks: Vec::new(),
        }],
        coverage: CrawlCoverage::default(),
        resources: Vec::new(),
        page_resources: Vec::new(),
        analysis_totals: Vec::new(),
        page_diagnostics: vec![
            PageDiagnostics {
                url: "https://example.com/a".to_owned(),
                http_status: Some(200),
                page_type: PageType::Unknown,
                status: PageCrawlStatus::Investigated,
                checks_passed: 0,
                checks_failed: 1,
                checks_skipped: 0,
                checks_unavailable: 0,
                findings: vec![make_pf(
                    "a11y.images.alt",
                    "Missing alt",
                    Severity::High,
                    shared_ref.clone(),
                )],
                external_links: Vec::new(),
            },
            PageDiagnostics {
                url: "https://example.com/b".to_owned(),
                http_status: Some(200),
                page_type: PageType::Unknown,
                status: PageCrawlStatus::Investigated,
                checks_passed: 0,
                checks_failed: 1,
                checks_skipped: 0,
                checks_unavailable: 0,
                findings: vec![make_pf(
                    "a11y.images.alt",
                    "Missing alt",
                    Severity::High,
                    shared_ref,
                )],
                external_links: Vec::new(),
            },
        ],
        page_validators: Vec::new(),
        recovery_errors: Vec::new(),
        browser_sampling: None,
    };

    let grouped = group_fixes_by_component(&summary);
    assert_eq!(grouped.len(), 2);
    assert_eq!(grouped[0].group_id, "FIX-1");
    assert_eq!(grouped[0].scope, FixScope::SharedComponent);
    assert_eq!(grouped[0].affected_urls.len(), 2);
    assert_eq!(grouped[1].scope, FixScope::SiteWide);
}

#[test]
fn failed_shared_resource_is_attributed_as_systemic_dependency_issue() {
    let p1 = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let p2 = AuditTarget::parse("https://example.org/about", TargetPolicy::PublicOnly).unwrap();
    let pages = vec![
        DiscoveredPage {
            url: p1.clone(),
            page_type: PageType::Homepage,
            depth: 0,
            status: PageCrawlStatus::Investigated,
        },
        DiscoveredPage {
            url: p2.clone(),
            page_type: PageType::Article,
            depth: 1,
            status: PageCrawlStatus::Investigated,
        },
    ];
    let resources = vec![ResourceObservation {
        url: "https://example.org/assets/app.js".to_owned(),
        kind: ResourceKind::Script,
        status: ResourceStatus::Failed,
        http_status: Some(500),
        content_type: None,
        content_encoding: None,
        byte_len: None,
        cache_control: None,
        etag_present: None,
        last_modified_present: None,
        truncated: false,
        error: None,
        content_signals: None,
        content_hash: None,
        sniffed_mime: None,
        image_dimensions: None,
    }];
    let edges = vec![
        PageResourceEdge {
            page_url: p1.as_str().to_owned(),
            resource_url: "https://example.org/assets/app.js".to_owned(),
            kind: ResourceKind::Script,
        },
        PageResourceEdge {
            page_url: p2.as_str().to_owned(),
            resource_url: "https://example.org/assets/app.js".to_owned(),
            kind: ResourceKind::Script,
        },
    ];

    let issues = cluster_failed_resource_dependencies(&resources, &edges, &pages);
    assert_eq!(issues.len(), 1);
    assert_eq!(
        issues[0].rule_id.as_str(),
        "netz.dependency.shared_resource_failure"
    );
    assert_eq!(issues[0].affected_urls.len(), 2);
    assert_eq!(issues[0].severity, Severity::High);
    assert_eq!(issues[0].shared_cause_confidence, Confidence::High);
    assert!(issues[0].summary.contains("HTTP 500"));
}

#[test]
fn canonical_origin_alias_allows_apex_www_and_http_upgrade_only() {
    let apex = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let www = AuditTarget::parse("https://www.example.org/home", TargetPolicy::PublicOnly).unwrap();
    let http_apex = AuditTarget::parse("http://example.org/", TargetPolicy::PublicOnly).unwrap();
    let sub = AuditTarget::parse("https://blog.example.org/", TargetPolicy::PublicOnly).unwrap();
    let foreign = AuditTarget::parse("https://other.example/", TargetPolicy::PublicOnly).unwrap();

    assert!(is_canonical_origin_alias(&apex, &www));
    assert!(is_canonical_origin_alias(&www, &apex));
    assert!(is_canonical_origin_alias(&http_apex, &www));
    assert!(!is_canonical_origin_alias(&apex, &sub));
    assert!(!is_canonical_origin_alias(&apex, &foreign));
}

#[test]
fn discovers_external_anchor_links_without_same_origin_or_non_http() {
    let base = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    let obs = DocumentObservations::from_html(
        r#"<html><body>
            <a href="/internal">Internal</a>
            <a href="https://example.org/same#frag">Same</a>
            <a href="https://docs.other.example/guide#section">Other</a>
            <a href="mailto:hi@example.org">Mail</a>
            <a href="javascript:void(0)">JS</a>
        </body></html>"#,
    );
    let ext = discover_external_links(&base, &obs);
    assert_eq!(ext, vec!["https://docs.other.example/guide".to_owned()]);
}
