use super::duplicates::compute_text_simhash;
use super::*;
use crate::domain::Finding;

fn page(url: &str) -> GraphPageInput {
    GraphPageInput {
        url: url.to_owned(),
        requested_url: url.to_owned(),
        status_code: Some(200),
        redirect_targets: Vec::new(),
        depth: 1,
        in_sitemap: true,
        indexable: true,
        canonical_url: Some(url.to_owned()),
        title: Some(format!("Title {url}")),
        meta_description: Some(format!("Desc {url}")),
        internal_links: Vec::new(),
        internal_link_anchors: Vec::new(),
        hreflangs: Vec::new(),
        same_page_fragments: Vec::new(),
        all_ids: HashSet::new(),
        lang: Some("en".to_owned()),
        entities: Vec::new(),
        resources: Vec::new(),
        text_simhash: None,
        word_count: None,
        chrome_fingerprint: None,
    }
}

#[test]
fn detects_broken_links_redirects_noindex_anchors_orphans_and_duplicates() {
    let mut home = page("https://example.com/");
    home.depth = 0;
    home.internal_links = vec![
        "https://example.com/missing".to_owned(),
        "https://example.com/old".to_owned(),
        "https://example.com/private".to_owned(),
    ];
    home.same_page_fragments = vec!["nonexistent".to_owned()];

    let mut missing = page("https://example.com/missing");
    missing.status_code = Some(404);
    missing.indexable = false;

    let mut new_target = page("https://example.com/new");
    new_target.requested_url = "https://example.com/old".to_owned();
    new_target.title = home.title.clone();

    let mut private = page("https://example.com/private");
    private.indexable = false;

    let orphan = page("https://example.com/orphan");

    let graph = ApplicationGraph::from_pages(&[home, missing, new_target, private, orphan], true);
    let results = analyse(&graph);
    let rule_ids: Vec<&str> = results
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();

    assert!(rule_ids.contains(&RULE_BROKEN_INTERNAL_LINKS));
    assert!(rule_ids.contains(&RULE_LINKS_TO_REDIRECTS));
    assert!(rule_ids.contains(&RULE_LINKS_TO_NON_INDEXABLE));
    assert!(rule_ids.contains(&RULE_BROKEN_ANCHORS));
    assert!(rule_ids.contains(&RULE_ORPHAN_CANDIDATES));
    assert!(rule_ids.contains(&RULE_DUPLICATE_METADATA));
}

#[test]
fn detects_canonical_chain_loop_and_missing_hreflang_reciprocity() {
    let mut en = page("https://example.com/en");
    en.canonical_url = Some("https://example.com/de".to_owned());
    en.hreflangs = vec![
        HreflangObs {
            lang: "en".to_owned(),
            href: "https://example.com/en".to_owned(),
        },
        HreflangObs {
            lang: "de".to_owned(),
            href: "https://example.com/de".to_owned(),
        },
    ];

    let mut de = page("https://example.com/de");
    de.canonical_url = Some("https://example.com/en".to_owned());
    de.hreflangs = vec![HreflangObs {
        lang: "de".to_owned(),
        href: "https://example.com/de".to_owned(),
    }];

    let graph = ApplicationGraph::from_pages(&[en, de], true);
    let results = analyse(&graph);
    let rule_ids: Vec<&str> = results
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();

    assert!(rule_ids.contains(&RULE_CANONICAL_GRAPH));
    assert!(rule_ids.contains(&RULE_HREFLANG_RECIPROCITY));
    assert!(rule_ids.contains(&RULE_HREFLANG_TARGETS));
}

#[test]
fn detects_cross_page_entity_conflicts_and_dangling_entities() {
    let mut p1 = page("https://example.com/a");
    p1.entities = vec![SchemaEntitySummary {
        id: Some("https://example.com/#org".to_owned()),
        entity_types: vec!["Organization".to_owned()],
        name: Some("Acme Corp".to_owned()),
        same_as: Vec::new(),
        referenced_ids: vec!["https://example.com/#missing-author".to_owned()],
    }];

    let mut p2 = page("https://example.com/b");
    p2.entities = vec![SchemaEntitySummary {
        id: Some("https://example.com/#org".to_owned()),
        entity_types: vec!["Organization".to_owned()],
        name: Some("Different Name".to_owned()),
        same_as: Vec::new(),
        referenced_ids: Vec::new(),
    }];

    let graph = ApplicationGraph::from_pages(&[p1, p2], true);
    let results = analyse(&graph);
    let rule_ids: Vec<&str> = results
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();

    assert!(rule_ids.contains(&RULE_ENTITY_CONFLICTS));
    assert!(rule_ids.contains(&RULE_DANGLING_ENTITIES));
}

#[test]
fn detects_split_identity_entities_across_pages() {
    let mut p1 = page("https://example.com/a");
    p1.entities = vec![SchemaEntitySummary {
        id: Some("https://example.com/#org-1".to_owned()),
        entity_types: vec!["Organization".to_owned()],
        name: Some("Acme Corp".to_owned()),
        same_as: Vec::new(),
        referenced_ids: Vec::new(),
    }];
    let mut p2 = page("https://example.com/b");
    p2.entities = vec![SchemaEntitySummary {
        id: Some("https://example.com/#org-2".to_owned()),
        entity_types: vec!["Organization".to_owned()],
        name: Some("Acme Corp".to_owned()),
        same_as: Vec::new(),
        referenced_ids: Vec::new(),
    }];
    let graph = ApplicationGraph::from_pages(&[p1, p2], true);
    let results = analyse(&graph);
    let conflict = results
        .iter()
        .flat_map(|r| r.findings.iter())
        .find(|f| f.rule_id.as_str() == RULE_ENTITY_CONFLICTS)
        .expect("expected split-identity entity finding");
    assert!(conflict.summary.contains("split-identity `Acme Corp`"));
}

#[test]
fn detects_deep_crawl_depth_and_sitemap_non_indexable() {
    let mut p1 = page("https://example.com/deep");
    p1.depth = 4;
    p1.in_sitemap = true;
    p1.indexable = false;

    let graph = ApplicationGraph::from_pages(&[p1], true);
    let results = analyse(&graph);
    let rule_ids: Vec<&str> = results
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();

    assert!(rule_ids.contains(&RULE_DEEP_CRAWL_DEPTH));
    assert!(rule_ids.contains(&RULE_SITEMAP_NON_INDEXABLE));
}

#[test]
fn detects_excessive_redirects_crawl_traps_and_resource_graph_dependencies() {
    let mut p1 = page("https://example.com/filter?color=1");
    p1.redirect_targets = vec![
        "https://example.com/old1".to_owned(),
        "https://example.com/old2".to_owned(),
    ];
    p1.resources = vec![GraphResourceInput {
        url: "https://cdn.thirdparty.test/broken.js".to_owned(),
        status_code: Some(404),
        transfer_size: Some(0),
        cache_control: None,
    }];
    let mut p2 = page("https://example.com/filter?color=2");
    p2.resources = p1.resources.clone();
    let p3 = page("https://example.com/filter?color=3");
    let p4 = page("https://example.com/filter?color=4");
    let p5 = page("https://example.com/filter?color=5");

    let graph = ApplicationGraph::from_pages(&[p1, p2, p3, p4, p5], true);
    let results = analyse(&graph);
    let rule_ids: Vec<&str> = results
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();

    assert!(rule_ids.contains(&RULE_EXCESSIVE_INTERNAL_REDIRECTS));
    assert!(rule_ids.contains(&RULE_CRAWL_TRAP_CANDIDATE));
    assert!(rule_ids.contains(&RULE_SHARED_FAILED_DEPENDENCY));
    assert!(rule_ids.contains(&RULE_THIRD_PARTY_CONCENTRATION));
}

#[test]
fn detects_trailing_slash_mixed_scheme_and_heavy_shared_asset() {
    let mut p1 = page("https://example.com/about");
    p1.resources = vec![GraphResourceInput {
        url: "https://example.com/vendor.js".to_owned(),
        status_code: Some(200),
        transfer_size: Some(700_000),
        cache_control: Some("no-cache".to_owned()),
    }];
    let mut p2 = page("https://example.com/about/");
    p2.resources = p1.resources.clone();
    let p3 = page("http://example.com/legacy");

    let graph = ApplicationGraph::from_pages(&[p1, p2, p3], true);
    let results = analyse(&graph);
    let rule_ids: Vec<&str> = results
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();

    assert!(rule_ids.contains(&RULE_TRAILING_SLASH_INCONSISTENCY));
    assert!(rule_ids.contains(&RULE_HTTP_HTTPS_MIXED_PAGES));
    assert!(rule_ids.contains(&RULE_HEAVY_SHARED_ASSET));
}

#[test]
fn detects_near_duplicate_pages_via_simhash() {
    let base_text = "NetzZwergenWacht inspects web application security accessibility performance structure and search metadata deterministically across every route in the application graph for reliable evidence and continuous quality assurance across large multi page web applications with deterministic verification and repeatable results.";
    let near_text = "NetzZwergenWacht inspects web application security accessibility performance structure and search metadata deterministically across every route in the application graph for reliable evidence and continuous quality assurance across large multi page web applications with deterministic verification and repeatable outputs.";
    let mut p1 = page("https://example.com/p1");
    p1.text_simhash = compute_text_simhash(base_text);
    let mut p2 = page("https://example.com/p2");
    p2.text_simhash = compute_text_simhash(near_text);
    let graph = ApplicationGraph::from_pages(&[p1, p2], true);
    let results = analyse(&graph);
    let rule_ids: Vec<&str> = results
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();
    assert!(rule_ids.contains(&RULE_NEAR_DUPLICATE_SIMHASH));
}

#[test]
fn detects_exact_duplicates_and_transitive_near_duplicate_clusters() {
    let mut exact_a = page("https://example.com/exact-a");
    exact_a.text_simhash = Some(0x0000_0000_0000_FFFF);
    let mut exact_b = page("https://example.com/exact-b");
    exact_b.text_simhash = Some(0x0000_0000_0000_FFFF);

    // Transitive near-duplicate chain: n1 ~ n2 (dist=4), n2 ~ n3 (dist=4), n1 ~ n3 (dist=8 > 6).
    let mut n1 = page("https://example.com/near-1");
    n1.text_simhash = Some(0x0000_FFFF_0000_0000);
    let mut n2 = page("https://example.com/near-2");
    n2.text_simhash = Some(0x0000_FFFF_0000_000F);
    let mut n3 = page("https://example.com/near-3");
    n3.text_simhash = Some(0x0000_FFFF_0000_00FF);

    let graph = ApplicationGraph::from_pages(&[exact_a, exact_b, n1, n2, n3], true);
    let results = analyse(&graph);
    let findings: Vec<&Finding> = results.iter().flat_map(|r| r.findings.iter()).collect();
    let exact_finding = findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_EXACT_DUPLICATE_CONTENT)
        .expect("exact duplicate finding should be present");
    assert!(exact_finding.summary.contains("exact-a"));
    assert!(exact_finding.summary.contains("exact-b"));

    let near_finding = findings
        .iter()
        .find(|f| f.rule_id.as_str() == RULE_NEAR_DUPLICATE_SIMHASH)
        .expect("near duplicate cluster finding should be present");
    assert!(
        near_finding.title.contains("(1)"),
        "expected 1 transitive near-duplicate cluster, got: {}",
        near_finding.title
    );
    assert!(near_finding.summary.contains("near-1"));
    assert!(near_finding.summary.contains("near-2"));
    assert!(near_finding.summary.contains("near-3"));
}

#[test]
fn computes_bfs_click_depth_from_home_ignoring_sitemap_shortcut() {
    let mut home = page("https://example.com/");
    home.depth = 0;
    home.internal_links = vec!["https://example.com/a".to_owned()];
    let mut a = page("https://example.com/a");
    a.depth = 1;
    a.internal_links = vec!["https://example.com/b".to_owned()];
    let mut b = page("https://example.com/b");
    b.depth = 1; // sitemap shortcut depth, but 2 clicks from home
    b.internal_links = vec!["https://example.com/c".to_owned()];
    let mut c = page("https://example.com/c");
    c.depth = 1;
    c.internal_links = vec!["https://example.com/d".to_owned()];
    let mut d = page("https://example.com/d");
    d.depth = 1; // 4 clicks from home

    let graph = ApplicationGraph::from_pages(&[home, a, b, c, d], true);
    assert_eq!(graph.click_depth("https://example.com/"), Some(0));
    assert_eq!(graph.click_depth("https://example.com/a"), Some(1));
    assert_eq!(graph.click_depth("https://example.com/b"), Some(2));
    assert_eq!(graph.click_depth("https://example.com/c"), Some(3));
    assert_eq!(graph.click_depth("https://example.com/d"), Some(4));

    let results = analyse(&graph);
    let ids: Vec<&str> = results
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();
    assert!(ids.contains(&RULE_DEEP_CRAWL_DEPTH));
}

#[test]
fn flags_inconsistent_url_slug_conventions() {
    let p1 = page("https://example.com/about-us");
    let p2 = page("https://example.com/our_team");
    let p3 = page("https://example.com/contactPage");
    let p4 = page("https://example.com/privacy-policy");
    let graph = ApplicationGraph::from_pages(&[p1, p2, p3, p4], true);
    let results = analyse(&graph);
    assert!(
        results
            .iter()
            .flat_map(|r| &r.findings)
            .any(|f| f.rule_id.as_str() == RULE_SLUG_CONVENTION)
    );

    let c1 = page("https://example.com/about-us");
    let c2 = page("https://example.com/our-team");
    let c3 = page("https://example.com/contact-page");
    let c4 = page("https://example.com/privacy-policy");
    let clean_graph = ApplicationGraph::from_pages(&[c1, c2, c3, c4], true);
    let clean_results = analyse(&clean_graph);
    assert!(
        !clean_results
            .iter()
            .flat_map(|r| &r.findings)
            .any(|f| f.rule_id.as_str() == RULE_SLUG_CONVENTION)
    );
}

#[test]
fn flags_local_business_repeated_on_most_indexable_pages() {
    let lb = || SchemaEntitySummary {
        id: Some("#org".to_owned()),
        entity_types: vec!["LocalBusiness".to_owned()],
        name: Some("Acme".to_owned()),
        same_as: Vec::new(),
        referenced_ids: Vec::new(),
    };
    let pages: Vec<GraphPageInput> = (0..4)
        .map(|i| {
            let mut p = page(&format!("https://example.com/p-{i}"));
            p.entities = vec![lb()];
            p
        })
        .collect();
    let graph = ApplicationGraph::from_pages(&pages, true);
    let res = analyse(&graph);
    assert!(
        res.iter()
            .flat_map(|r| &r.findings)
            .any(|f| f.rule_id.as_str() == RULE_LOCAL_BUSINESS_PER_PAGE)
    );
}

#[test]
fn flags_entity_identity_and_site_weak_caching() {
    let mut p1 = page("https://example.com/a");
    p1.entities = vec![SchemaEntitySummary {
        id: None,
        entity_types: vec!["Organization".to_owned()],
        name: Some("Acme Corp".to_owned()),
        same_as: Vec::new(),
        referenced_ids: Vec::new(),
    }];
    p1.resources = (0..5)
        .map(|i| GraphResourceInput {
            url: format!("https://example.com/assets/app-{i}.js"),
            status_code: Some(200),
            transfer_size: Some(1_024),
            cache_control: Some("max-age=60".to_owned()),
        })
        .collect();
    let mut p2 = page("https://example.com/b");
    p2.entities = vec![SchemaEntitySummary {
        id: None,
        entity_types: vec!["Organization".to_owned()],
        name: Some("Acme Corp".to_owned()),
        same_as: Vec::new(),
        referenced_ids: Vec::new(),
    }];
    let graph = ApplicationGraph::from_pages(&[p1, p2], true);
    let res = analyse(&graph);
    let ids: Vec<&str> = res
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();
    assert!(ids.contains(&RULE_ENTITY_IDENTITY));
    assert!(ids.contains(&RULE_SITE_WEAK_CACHING));
}

#[test]
fn flags_anchor_mismatch_oversized_js_and_oversized_images() {
    let mut home = page("https://example.com/");
    home.internal_links = vec!["https://example.com/pricing-plans".to_owned()];
    home.internal_link_anchors = vec![(
        "https://example.com/pricing-plans".to_owned(),
        "Winter photography gallery".to_owned(),
    )];
    home.resources = vec![
        GraphResourceInput {
            url: "https://example.com/app.js".to_owned(),
            status_code: Some(200),
            transfer_size: Some(300 * 1024),
            cache_control: None,
        },
        GraphResourceInput {
            url: "https://example.com/hero.png".to_owned(),
            status_code: Some(200),
            transfer_size: Some(700 * 1024),
            cache_control: None,
        },
    ];
    let mut target = page("https://example.com/pricing-plans");
    target.title = Some("Enterprise Pricing Plans".to_owned());
    let graph = ApplicationGraph::from_pages(&[home, target], true);
    let res = analyse(&graph);
    let ids: Vec<&str> = res
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();
    assert!(ids.contains(&RULE_ANCHOR_MISMATCH));
    assert!(ids.contains(&RULE_OVERSIZED_JS));
    assert!(ids.contains(&RULE_OVERSIZED_IMAGES));
}

#[test]
fn flags_dead_end_pages_sensitive_routes_and_resource_blast_radius() {
    let mut p0 = page("https://example.com/admin/panel");
    p0.resources = vec![GraphResourceInput {
        url: "https://cdn.example.net/core.js".to_owned(),
        status_code: Some(200),
        transfer_size: Some(2_048),
        cache_control: None,
    }];
    let mut pages = vec![p0];
    for i in 1..4 {
        let mut p = page(&format!("https://example.com/page-{i}"));
        p.internal_links = vec!["https://example.com/admin/panel".to_owned()];
        p.resources = vec![GraphResourceInput {
            url: "https://cdn.example.net/core.js".to_owned(),
            status_code: Some(200),
            transfer_size: Some(2_048),
            cache_control: None,
        }];
        pages.push(p);
    }
    let graph = ApplicationGraph::from_pages(&pages, true);
    let res = analyse(&graph);
    let ids: Vec<&str> = res
        .iter()
        .flat_map(|r| r.findings.iter().map(|f| f.rule_id.as_str()))
        .collect();
    assert!(ids.contains(&RULE_DEAD_END_PAGES));
    assert!(ids.contains(&RULE_SENSITIVE_ROUTE_DISCOVERED));
    assert!(ids.contains(&RULE_RESOURCE_BLAST_RADIUS));
}
