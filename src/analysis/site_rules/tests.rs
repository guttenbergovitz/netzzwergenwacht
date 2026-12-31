use super::*;
use crate::domain::CollectorOutcome;

fn feature_row(url: &str) -> PageFeatures {
    PageFeatures {
        url: url.to_owned(),
        requested_url: url.to_owned(),
        status_code: Some(200),
        depth: 1,
        bfs_click_depth: Some(1),
        in_sitemap: true,
        indexable: true,
        title: Some(format!("Title for {url}")),
        meta_description: Some(format!("Description for {url}")),
        canonical_url: Some(url.to_owned()),
        lang: Some("en".to_owned()),
        word_count: Some(320),
        internal_link_count: 5,
        hreflang_count: 0,
        text_simhash: None,
        schema_types: Vec::new(),
        chrome_fingerprint: Some(0x1111_2222_3333_4444),
        classification: PageTypeClassification::default(),
    }
}

#[test]
fn template_clustering_groups_pages_by_chrome_and_detects_inconsistency() {
    let fp = 0x1234_5678_9abc_def0;
    let mut p1 = feature_row("https://example.com/blog/1");
    p1.chrome_fingerprint = Some(fp);
    let mut p2 = feature_row("https://example.com/blog/2");
    p2.chrome_fingerprint = Some(fp);
    let mut p3 = feature_row("https://example.com/blog/3");
    p3.chrome_fingerprint = Some(fp);
    p3.meta_description = None;

    let table = PageFeaturesTable::from_pages([p1, p2, p3]);
    let clusters = cluster_templates(&table);
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].urls.len(), 3);

    let ctx = SiteRuleContext {
        pages: &table,
        graph: None,
        coverage_complete: true,
        robots_evidence: None,
        sitemap_evidences: &[],
        origin_probes: None,
    };
    let res = SiteRuleRegistry::with_default_rules().evaluate_all(&ctx);
    let ids: Vec<&str> = res
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();
    assert!(ids.contains(&RULE_SITE_TEMPLATE_CONSISTENCY));
}

#[test]
fn page_type_classifier_reports_confidence_and_signals() {
    let mut article = feature_row("https://example.com/posts/rust-engine");
    article.schema_types = vec!["Article".to_owned()];
    article.word_count = Some(600);
    let article_cls = classify_page_features(&article, false);
    assert_eq!(article_cls.page_type, PageType::Article);
    assert_eq!(article_cls.confidence, Confidence::High);
    assert!(article_cls.score_bps >= 9_000);
    assert!(
        article_cls
            .signals
            .iter()
            .any(|s| s == "schema:article_type")
    );

    let unknown = feature_row("https://example.com/custom-landing");
    let mut u = unknown;
    u.word_count = Some(50);
    u.internal_link_count = 2;
    let unknown_cls = classify_page_features(&u, false);
    assert_eq!(unknown_cls.page_type, PageType::Unknown);
    assert_eq!(unknown_cls.confidence, Confidence::Low);
}

#[test]
fn site_rule_registry_flags_language_description_and_thin_patterns() {
    let mut p1 = feature_row("https://example.com/a");
    p1.meta_description = None;
    p1.word_count = Some(60);

    let mut p2 = feature_row("https://example.com/b");
    p2.lang = None;
    p2.meta_description = None;
    p2.word_count = Some(90);

    let mut p3 = feature_row("https://example.com/c");
    p3.lang = Some("de".to_owned());
    p3.word_count = Some(40);

    let table = PageFeaturesTable::from_pages([p1, p2, p3]);
    let ctx = SiteRuleContext {
        pages: &table,
        graph: None,
        coverage_complete: true,
        robots_evidence: None,
        sitemap_evidences: &[],
        origin_probes: None,
    };
    let results = SiteRuleRegistry::with_default_rules().evaluate_all(&ctx);
    let ids: Vec<&str> = results
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();

    assert!(ids.contains(&RULE_SITE_LANGUAGE_CONSISTENCY));
    assert!(ids.contains(&RULE_SITE_MISSING_DESCRIPTION_PATTERN));
    assert!(ids.contains(&RULE_SITE_THIN_PAGE_CONCENTRATION));
}

#[test]
fn site_rule_registry_passes_healthy_site_and_skips_small_samples() {
    let small = PageFeaturesTable::from_pages([
        feature_row("https://example.com/"),
        feature_row("https://example.com/about"),
    ]);
    let small_ctx = SiteRuleContext {
        pages: &small,
        graph: None,
        coverage_complete: true,
        robots_evidence: None,
        sitemap_evidences: &[],
        origin_probes: None,
    };
    let small_res = SiteRuleRegistry::with_default_rules().evaluate_all(&small_ctx);
    assert!(small_res.iter().all(|r| r.findings.is_empty()));
    assert!(
        small_res
            .iter()
            .flat_map(|r| r.checks.iter())
            .all(|c| matches!(c, CheckStatus::Skipped { .. }))
    );

    let mut home = feature_row("https://example.com/");
    home.classification = PageTypeClassification {
        page_type: PageType::Homepage,
        confidence: Confidence::High,
        score_bps: 9_000,
        signals: vec!["root".to_owned()],
    };
    home.schema_types = vec!["WebSite".to_owned()];
    let mut contact = feature_row("https://example.com/contact");
    contact.classification = PageTypeClassification {
        page_type: PageType::Contact,
        confidence: Confidence::High,
        score_bps: 9_000,
        signals: vec!["path:contact".to_owned()],
    };
    contact.schema_types = vec!["ContactPage".to_owned()];
    let healthy = PageFeaturesTable::from_pages([
        home,
        feature_row("https://example.com/about"),
        feature_row("https://example.com/pricing"),
        contact,
    ]);
    let healthy_ctx = SiteRuleContext {
        pages: &healthy,
        graph: None,
        coverage_complete: true,
        robots_evidence: None,
        sitemap_evidences: &[],
        origin_probes: None,
    };
    let healthy_res = SiteRuleRegistry::with_default_rules().evaluate_all(&healthy_ctx);
    assert!(healthy_res.iter().all(|r| r.findings.is_empty()));
    assert!(
        healthy_res
            .iter()
            .flat_map(|r| r.checks.iter())
            .all(|c| matches!(c, CheckStatus::Passed { .. }))
    );
}

fn ctx_for<'a>(
    table: &'a PageFeaturesTable,
    robots: Option<&'a crate::discovery::robots::RobotsEvidence>,
    sitemaps: &'a [crate::discovery::sitemap::SitemapEvidence],
    probes: Option<&'a crate::collection::OriginProbes>,
) -> SiteRuleContext<'a> {
    SiteRuleContext {
        pages: table,
        graph: None,
        coverage_complete: true,
        robots_evidence: robots,
        sitemap_evidences: sitemaps,
        origin_probes: probes,
    }
}

fn finding_ids(ctx: &SiteRuleContext<'_>) -> Vec<String> {
    SiteRuleRegistry::with_default_rules()
        .evaluate_all(ctx)
        .into_iter()
        .flat_map(|r| r.findings.into_iter().map(|f| f.rule_id.to_string()))
        .collect()
}

#[test]
fn robots_rule_reports_blocked_ai_crawler_only_when_observed() {
    use crate::discovery::robots::{RobotsEvidence, RobotsOutcome};
    let table = PageFeaturesTable::from_pages([]);
    let observed = RobotsEvidence::parse("User-agent: GPTBot\nDisallow: /\n", Some(200));
    assert_eq!(observed.outcome, RobotsOutcome::Observed);
    let ids = finding_ids(&ctx_for(&table, Some(&observed), &[], None));
    assert!(ids.iter().any(|i| i == RULE_SITE_ROBOTS_AI_POLICY));

    let unavailable = RobotsEvidence::default();
    let ids = finding_ids(&ctx_for(&table, Some(&unavailable), &[], None));
    assert!(!ids.iter().any(|i| i == RULE_SITE_ROBOTS_AI_POLICY));
}

#[test]
fn sitemap_rule_flags_cross_origin_entries() {
    let table = PageFeaturesTable::from_pages([]);
    let bad = crate::discovery::sitemap::SitemapEvidence {
        cross_origin_locs: 2,
        ..Default::default()
    };
    let ids = finding_ids(&ctx_for(&table, None, std::slice::from_ref(&bad), None));
    assert!(ids.iter().any(|i| i == RULE_SITE_SITEMAP_HYGIENE));
}

#[test]
fn origin_probe_rule_flags_exposed_env_but_ignores_failed_probes() {
    use crate::collection::{OriginProbes, WellKnownPathProbe, WellKnownProbeObservation};
    use crate::domain::CollectorOutcome;
    let table = PageFeaturesTable::from_pages([]);
    let probes = OriginProbes {
        origin: "https://example.com".to_owned(),
        soft_404_baseline: None,
        well_known: vec![
            WellKnownPathProbe {
                path: "/.env".to_owned(),
                outcome: CollectorOutcome::Captured {
                    data: WellKnownProbeObservation {
                        final_url: "https://example.com/.env".to_owned(),
                        status_code: 200,
                        content_type: Some("text/plain".to_owned()),
                        body_bytes: 10,
                        body_preview: "KEY=1".to_owned(),
                    },
                },
            },
            WellKnownPathProbe {
                path: "/.git/config".to_owned(),
                outcome: CollectorOutcome::Failed {
                    error: "timeout".to_owned(),
                },
            },
        ],
        markdown_response: None,
    };
    let ids = finding_ids(&ctx_for(&table, None, &[], Some(&probes)));
    assert_eq!(
        ids.iter().filter(|i| *i == RULE_SITE_ORIGIN_PROBES).count(),
        1
    );
}

#[test]
fn llms_txt_rule_flags_missing_file_on_observed_404() {
    let table = PageFeaturesTable::from_pages([]);
    let probes = llms_probes(CollectorOutcome::Captured {
        data: llms_observation(404, Some("text/plain"), 9, "not found"),
    });
    let (findings, checks) = eval_llms_rule(&table, Some(&probes));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Info);
    assert!(findings[0].title.contains("not published"));
    assert!(
        matches!(checks.first(), Some(CheckStatus::Failed { rule_id, .. }) if rule_id.as_str() == RULE_SITE_LLMS_TXT)
    );
}

#[test]
fn llms_txt_rule_passes_for_spec_conformant_file() {
    let table = PageFeaturesTable::from_pages([]);
    let body = "# Example\n\n> A summary.\n\nDetails paragraph.\n\n## Docs\n\n- [Guide](https://example.com/docs.md): notes\n";
    let probes = llms_probes(CollectorOutcome::Captured {
        data: llms_observation(200, Some("text/markdown"), body.len(), body),
    });
    let (findings, checks) = eval_llms_rule(&table, Some(&probes));
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    assert!(
        matches!(checks.first(), Some(CheckStatus::Passed { rule_id, .. }) if rule_id.as_str() == RULE_SITE_LLMS_TXT)
    );
}

#[test]
fn llms_txt_rule_flags_missing_h1_and_headings_outside_outline() {
    let table = PageFeaturesTable::from_pages([]);
    let body = "## Section\n\n- [Guide](https://example.com/docs.md)\n\n### Too deep\n";
    let probes = llms_probes(CollectorOutcome::Captured {
        data: llms_observation(200, Some("text/markdown"), body.len(), body),
    });
    let (findings, _) = eval_llms_rule(&table, Some(&probes));
    let kinds: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
    assert!(
        kinds.iter().any(|t| t.contains("required H1")),
        "headings: {kinds:?}"
    );
    assert!(
        kinds
            .iter()
            .any(|t| t.contains("outside the specified outline")),
        "headings: {kinds:?}"
    );
}

#[test]
fn llms_txt_rule_flags_list_items_without_links_and_invalid_targets() {
    let table = PageFeaturesTable::from_pages([]);
    let body = "# Example\n\n## Docs\n\n- just plain text\n- [Ok](https://example.com/a.md)\n- [Bad](javascript:alert(1))\n";
    let probes = llms_probes(CollectorOutcome::Captured {
        data: llms_observation(200, Some("text/markdown"), body.len(), body),
    });
    let (findings, _) = eval_llms_rule(&table, Some(&probes));
    assert!(
        findings
            .iter()
            .any(|f| f.title.contains("without the required markdown link"))
    );
    assert!(
        findings
            .iter()
            .any(|f| f.title.contains("hyperlink target is not a usable URL"))
    );
}

#[test]
fn llms_txt_rule_marks_unavailable_for_failed_probe() {
    let table = PageFeaturesTable::from_pages([]);
    let probes = llms_probes(CollectorOutcome::Failed {
        error: "timeout".to_owned(),
    });
    let (findings, checks) = eval_llms_rule(&table, Some(&probes));
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    match checks.first() {
        Some(CheckStatus::Unavailable {
            rule_id, reason, ..
        }) => {
            assert_eq!(rule_id.as_str(), RULE_SITE_LLMS_TXT);
            assert!(reason.contains("timeout"));
        }
        other => panic!("expected unavailable check, got {other:?}"),
    }
}

#[test]
fn llms_txt_rule_flags_html_catch_all_without_validating() {
    let table = PageFeaturesTable::from_pages([]);
    let probes = llms_probes(CollectorOutcome::Captured {
        data: llms_observation(200, Some("text/html; charset=utf-8"), 100, "<html></html>"),
    });
    let (findings, _) = eval_llms_rule(&table, Some(&probes));
    assert_eq!(findings.len(), 1);
    assert!(findings[0].title.contains("serves HTML"));
    assert_eq!(findings[0].severity, Severity::Info);
}

#[test]
fn llms_txt_rule_flags_oversized_file_and_truncated_preview() {
    let table = PageFeaturesTable::from_pages([]);
    // 200 KiB body, only the prefix observed.
    let probes = llms_probes(CollectorOutcome::Partial {
        data: llms_observation(200, Some("text/plain"), 200 * 1024, "# Example\n"),
        warnings: vec!["preview truncated".to_owned()],
    });
    let (findings, _) = eval_llms_rule(&table, Some(&probes));
    assert!(
        findings
            .iter()
            .any(|f| f.title.contains("larger than 100 KiB")),
        "findings: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.title.contains("bounded prefix")),
        "findings: {findings:?}"
    );
}

#[test]
fn llms_txt_rule_emits_nothing_without_probes() {
    let table = PageFeaturesTable::from_pages([]);
    let (findings, checks) = eval_llms_rule(&table, None);
    assert!(
        findings.is_empty(),
        "unexpected findings without probes: {findings:?}"
    );
    assert!(
        checks.is_empty(),
        "unexpected checks without probes: {checks:?}"
    );
}

fn llms_observation(
    status_code: u16,
    content_type: Option<&str>,
    body_bytes: usize,
    preview: &str,
) -> crate::collection::WellKnownProbeObservation {
    crate::collection::WellKnownProbeObservation {
        final_url: "https://example.com/llms.txt".to_owned(),
        status_code,
        content_type: content_type.map(str::to_owned),
        body_bytes,
        body_preview: preview.to_owned(),
    }
}

fn llms_probes(
    outcome: crate::domain::CollectorOutcome<crate::collection::WellKnownProbeObservation>,
) -> crate::collection::OriginProbes {
    crate::collection::OriginProbes {
        origin: "https://example.com".to_owned(),
        soft_404_baseline: None,
        well_known: vec![crate::collection::WellKnownPathProbe {
            path: "/llms.txt".to_owned(),
            outcome,
        }],
        markdown_response: None,
    }
}

fn eval_llms_rule(
    table: &PageFeaturesTable,
    probes: Option<&crate::collection::OriginProbes>,
) -> (Vec<Finding>, Vec<CheckStatus>) {
    let mut findings = Vec::new();
    let mut checks = Vec::new();
    SiteRule::evaluate(
        &SiteLlmsTxtRule,
        &ctx_for(table, None, &[], probes),
        &mut findings,
        &mut checks,
    );
    (findings, checks)
}

#[test]
fn markdown_response_rule_distinguishes_markdown_html_5xx_and_failed() {
    let table = PageFeaturesTable::from_pages([]);
    let run = |outcome: CollectorOutcome<crate::collection::WellKnownProbeObservation>| {
        let probes = crate::collection::OriginProbes {
            origin: "https://example.com".to_owned(),
            soft_404_baseline: None,
            well_known: Vec::new(),
            markdown_response: Some(outcome),
        };
        let mut findings = Vec::new();
        let mut checks = Vec::new();
        SiteRule::evaluate(
            &SiteMarkdownResponseRule,
            &ctx_for(&table, None, &[], Some(&probes)),
            &mut findings,
            &mut checks,
        );
        (findings, checks)
    };

    let (f_ok, c_ok) = run(CollectorOutcome::Captured {
        data: llms_observation(200, Some("text/markdown; charset=utf-8"), 128, "# Home"),
    });
    assert_eq!(f_ok, []);
    assert!(matches!(c_ok[0], CheckStatus::Passed { .. }));

    let (f_html, _) = run(CollectorOutcome::Captured {
        data: llms_observation(200, Some("text/html"), 512, "<html></html>"),
    });
    assert_eq!(f_html.len(), 1);
    assert_eq!(f_html[0].rule_id.as_str(), RULE_SITE_MARKDOWN_RESPONSE);
    assert_eq!(f_html[0].severity, Severity::Info);

    let (f_500, _) = run(CollectorOutcome::Captured {
        data: llms_observation(500, Some("text/plain"), 12, "error"),
    });
    assert_eq!(f_500.len(), 1);
    assert_eq!(f_500[0].severity, Severity::Low);

    let (f_err, c_err) = run(CollectorOutcome::Failed {
        error: "timeout".to_owned(),
    });
    assert_eq!(f_err, []);
    assert!(matches!(c_err[0], CheckStatus::Unavailable { .. }));
}

#[test]
fn sitemap_coverage_and_lastmod_churn_rules_flag_gaps_and_build_stamps() {
    use crate::discovery::sitemap::SitemapUrlEntry;
    use crate::discovery::{SitemapEvidence, SitemapKind};
    let mut p1 = feature_row("https://example.com/1");
    p1.in_sitemap = true;
    let mut p2 = feature_row("https://example.com/2");
    p2.in_sitemap = true;
    let mut p3 = feature_row("https://example.com/3");
    p3.in_sitemap = false;
    let table = PageFeaturesTable::from_pages([p1, p2, p3]);
    let entry = |loc: &str, lastmod: &str| SitemapUrlEntry {
        loc: loc.to_owned(),
        lastmod: Some(lastmod.to_owned()),
        changefreq: None,
        priority: None,
        alternates: Vec::new(),
    };
    let sitemap = SitemapEvidence {
        kind: SitemapKind::UrlSet,
        urls: vec![
            entry("https://example.com/1", "2026-12-01T10:00:00Z"),
            entry("https://example.com/2", "2026-12-01T10:01:00Z"),
            entry("https://example.com/3", "2026-12-01T10:02:00Z"),
            entry("https://example.com/4", "2026-12-01T10:03:00Z"),
            entry("https://example.com/5", "2026-12-01T10:04:00Z"),
        ],
        ..SitemapEvidence::default()
    };
    let mut f = Vec::new();
    let mut c = Vec::new();
    let sitemaps = std::slice::from_ref(&sitemap);
    SiteRule::evaluate(
        &SiteSitemapCoverageRule,
        &ctx_for(&table, None, sitemaps, None),
        &mut f,
        &mut c,
    );
    SiteRule::evaluate(
        &SiteSitemapLastmodChurnRule,
        &ctx_for(&table, None, sitemaps, None),
        &mut f,
        &mut c,
    );
    let ids: Vec<&str> = f.iter().map(|x| x.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_SITE_SITEMAP_COVERAGE));
    assert!(ids.contains(&RULE_SITE_SITEMAP_LASTMOD_CHURN));
}

#[test]
fn contact_page_and_expected_schema_type_rules_flag_missing_signals() {
    let mut home = feature_row("https://example.com/");
    home.classification = PageTypeClassification {
        page_type: PageType::Homepage,
        confidence: Confidence::High,
        score_bps: 9_000,
        signals: vec!["root".to_owned()],
    };
    home.schema_types = Vec::new();
    let p2 = feature_row("https://example.com/about");
    let p3 = feature_row("https://example.com/pricing");
    let table = PageFeaturesTable::from_pages([home, p2, p3]);
    let mut f = Vec::new();
    let mut c = Vec::new();
    SiteRule::evaluate(
        &SiteContactPageRule,
        &ctx_for(&table, None, &[], None),
        &mut f,
        &mut c,
    );
    SiteRule::evaluate(
        &SiteExpectedSchemaTypeRule,
        &ctx_for(&table, None, &[], None),
        &mut f,
        &mut c,
    );
    let ids: Vec<&str> = f.iter().map(|x| x.rule_id.as_str()).collect();
    assert!(ids.contains(&RULE_SITE_CONTACT_PAGE));
    assert!(ids.contains(&RULE_SITE_EXPECTED_SCHEMA_TYPE));
}
