//! Wave I — Application Graph deterministic analysis (`NetzZwerg`, `SuchZwerg`, `StrukturZwerg`, `InhaltsZwerg`).
//!
//! Evaluates cross-page relationships (broken internal links, links to
//! redirects or non-indexable pages, broken fragment anchors, orphan sitemap
//! candidates, canonical chains/loops, `hreflang` reciprocity/self-reference,
//! and duplicate titles/descriptions) over a typed [`ApplicationGraph`]
//! without performing network I/O.

mod duplicates;
mod links;
mod metadata;
mod resources;

use crate::analysis::document::HreflangObs;
use crate::analysis::schema::SchemaEntitySummary;
use crate::brigade::DwarfId;
use crate::domain::AnalyserResult;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use self::duplicates::check_near_duplicate_simhash;
pub use self::duplicates::compute_text_simhash;
use self::links::{
    check_anchor_mismatch, check_broken_anchors, check_broken_internal_links,
    check_canonical_graph, check_crawl_trap_candidates, check_dead_end_pages,
    check_deep_crawl_depth, check_excessive_internal_redirects, check_hreflang_reciprocity,
    check_hreflang_targets, check_links_to_non_indexable, check_links_to_redirects,
    check_orphan_candidates, check_sensitive_routes_discovered, check_slug_convention_consistency,
    check_trailing_slash_and_scheme_consistency,
};
use self::metadata::{
    check_duplicate_metadata, check_entity_graph, check_entity_identity_graph,
    check_local_business_per_page, check_sitemap_non_indexable,
};
use self::resources::{
    check_heavy_shared_assets, check_oversized_js_and_images, check_resource_blast_radius,
    check_resource_graph_dependencies, check_site_weak_caching,
};

const RULE_BROKEN_INTERNAL_LINKS: &str = "graph.links.broken_internal";

const RULE_LINKS_TO_REDIRECTS: &str = "graph.links.to_redirects";

const RULE_LINKS_TO_NON_INDEXABLE: &str = "graph.links.to_non_indexable";

const RULE_BROKEN_ANCHORS: &str = "graph.links.broken_anchors";

const RULE_ORPHAN_CANDIDATES: &str = "graph.crawl.orphan_candidates";

const RULE_CANONICAL_GRAPH: &str = "graph.seo.canonical_chain_or_loop";

const RULE_HREFLANG_RECIPROCITY: &str = "graph.i18n.hreflang_reciprocity";

const RULE_HREFLANG_TARGETS: &str = "graph.i18n.hreflang_targets";

const RULE_DUPLICATE_METADATA: &str = "graph.content.duplicate_metadata";

const RULE_ENTITY_CONFLICTS: &str = "graph.schema.entity_conflicts";

const RULE_DANGLING_ENTITIES: &str = "graph.schema.dangling_entities";

const RULE_DEEP_CRAWL_DEPTH: &str = "graph.crawl.deep_crawl_depth";

const RULE_SITEMAP_NON_INDEXABLE: &str = "graph.seo.sitemap_non_indexable";

const RULE_EXCESSIVE_INTERNAL_REDIRECTS: &str = "graph.links.excessive_internal_redirects";

const RULE_CRAWL_TRAP_CANDIDATE: &str = "graph.crawl.trap_candidate";

const RULE_SHARED_FAILED_DEPENDENCY: &str = "graph.resources.shared_failed_dependency";

const RULE_THIRD_PARTY_CONCENTRATION: &str = "graph.resources.third_party_concentration";

const RULE_TRAILING_SLASH_INCONSISTENCY: &str = "graph.seo.trailing_slash_inconsistency";

const RULE_HTTP_HTTPS_MIXED_PAGES: &str = "graph.seo.http_https_mixed_pages";

const RULE_HEAVY_SHARED_ASSET: &str = "graph.resources.heavy_shared_asset";

const RULE_NEAR_DUPLICATE_SIMHASH: &str = "graph.content.near_duplicate_simhash";

const RULE_EXACT_DUPLICATE_CONTENT: &str = "graph.content.exact_duplicate";

const RULE_SLUG_CONVENTION: &str = "graph.url.slug_convention";

const RULE_LOCAL_BUSINESS_PER_PAGE: &str = "graph.schema.local_business_per_page";

const RULE_ENTITY_IDENTITY: &str = "graph.schema.entity_identity";

const RULE_SITE_WEAK_CACHING: &str = "graph.resources.weak_caching";

const RULE_ANCHOR_MISMATCH: &str = "graph.links.anchor_mismatch";

const RULE_OVERSIZED_JS: &str = "graph.resources.oversized_js";

const RULE_OVERSIZED_IMAGES: &str = "graph.resources.oversized_images";

const RULE_DEAD_END_PAGES: &str = "graph.crawl.dead_end_pages";

const RULE_RESOURCE_BLAST_RADIUS: &str = "graph.resources.blast_radius";

const RULE_SENSITIVE_ROUTE_DISCOVERED: &str = "sec.exposure.sensitive_route_discovered";

/// All rule identifiers evaluated by the Application Graph engine.
pub const ALL_RULES: &[&str] = &[
    RULE_BROKEN_INTERNAL_LINKS,
    RULE_LINKS_TO_REDIRECTS,
    RULE_LINKS_TO_NON_INDEXABLE,
    RULE_BROKEN_ANCHORS,
    RULE_ORPHAN_CANDIDATES,
    RULE_CANONICAL_GRAPH,
    RULE_HREFLANG_RECIPROCITY,
    RULE_HREFLANG_TARGETS,
    RULE_DUPLICATE_METADATA,
    RULE_ENTITY_CONFLICTS,
    RULE_DANGLING_ENTITIES,
    RULE_DEEP_CRAWL_DEPTH,
    RULE_SITEMAP_NON_INDEXABLE,
    RULE_EXCESSIVE_INTERNAL_REDIRECTS,
    RULE_CRAWL_TRAP_CANDIDATE,
    RULE_SHARED_FAILED_DEPENDENCY,
    RULE_THIRD_PARTY_CONCENTRATION,
    RULE_TRAILING_SLASH_INCONSISTENCY,
    RULE_HTTP_HTTPS_MIXED_PAGES,
    RULE_HEAVY_SHARED_ASSET,
    RULE_NEAR_DUPLICATE_SIMHASH,
    RULE_EXACT_DUPLICATE_CONTENT,
    RULE_SLUG_CONVENTION,
    RULE_LOCAL_BUSINESS_PER_PAGE,
    RULE_ENTITY_IDENTITY,
    RULE_SITE_WEAK_CACHING,
    RULE_ANCHOR_MISMATCH,
    RULE_OVERSIZED_JS,
    RULE_OVERSIZED_IMAGES,
    RULE_DEAD_END_PAGES,
    RULE_RESOURCE_BLAST_RADIUS,
    RULE_SENSITIVE_ROUTE_DISCOVERED,
];

/// Compact subresource record attached to a [`GraphPageInput`] for `ResourceGraph` projection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphResourceInput {
    /// Subresource URL.
    pub url: String,
    /// Observed HTTP status code, if known.
    pub status_code: Option<u16>,
    /// Observed transfer size in bytes, if known.
    pub transfer_size: Option<u64>,
    /// Observed `Cache-Control` header, if known.
    pub cache_control: Option<String>,
}

/// Per-page input record used to construct an [`ApplicationGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPageInput {
    /// Normalised final URL after redirects.
    pub url: String,
    /// Original requested URL before redirects.
    pub requested_url: String,
    /// HTTP status code (`None` if unreachable or collection failed).
    pub status_code: Option<u16>,
    /// Intermediate redirect targets traversed before reaching `url`.
    pub redirect_targets: Vec<String>,
    /// BFS hop depth from seed (`0` = seed).
    pub depth: usize,
    /// Whether this URL was present in `sitemap.xml`.
    pub in_sitemap: bool,
    /// Whether the page is indexable (HTTP 200 and not `noindex`).
    pub indexable: bool,
    /// Resolved `<link rel="canonical">` URL, if declared.
    pub canonical_url: Option<String>,
    /// Trimmed `<title>`, if present.
    pub title: Option<String>,
    /// Trimmed `<meta name="description">`, if present.
    pub meta_description: Option<String>,
    /// Resolved same-origin internal link target URLs (fragments stripped).
    pub internal_links: Vec<String>,
    /// Bounded `(target_url, anchor_text)` pairs for internal links used by anchor-mismatch analysis.
    #[serde(default)]
    pub internal_link_anchors: Vec<(String, String)>,
    /// Resolved `hreflang` alternate declarations.
    pub hreflangs: Vec<HreflangObs>,
    /// Same-page fragment targets (without leading `#`).
    pub same_page_fragments: Vec<String>,
    /// All element `id`s present on this page.
    pub all_ids: HashSet<String>,
    /// Primary document language (`<html lang="...">`), if declared.
    pub lang: Option<String>,
    /// Structured data entities extracted from JSON-LD blocks on this page.
    pub entities: Vec<SchemaEntitySummary>,
    /// Optional subresource observations for cross-page `ResourceGraph` correlation.
    pub resources: Vec<GraphResourceInput>,
    /// Optional 64-bit `SimHash` of visible body text for near-duplicate clustering.
    pub text_simhash: Option<u64>,
    /// Optional visible word count extracted from `<body>`.
    pub word_count: Option<usize>,
    /// Optional 64-bit chrome fingerprint for template clustering.
    pub chrome_fingerprint: Option<u64>,
}

/// Normalised application-level URL, link, canonical, and hreflang graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationGraph {
    /// Pages indexed by their primary URL (`url`).
    pub pages: BTreeMap<String, GraphPageInput>,
    /// Map from `requested_url` -> final `url` for redirected nodes.
    pub redirect_map: BTreeMap<String, String>,
    /// Incoming internal link sources per target URL.
    pub incoming_links: BTreeMap<String, BTreeSet<String>>,
    /// Shortest BFS click-depth from the home/seed page following internal links.
    pub bfs_click_depth: BTreeMap<String, usize>,
    /// Whether all discovered internal targets are present in `pages`.
    pub coverage_complete: bool,
}

impl ApplicationGraph {
    /// Builds an [`ApplicationGraph`] from crawled page records.
    #[must_use]
    pub fn from_pages(inputs: &[GraphPageInput], coverage_complete: bool) -> Self {
        let mut pages = BTreeMap::new();
        let mut redirect_map = BTreeMap::new();
        let mut incoming_links: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for page in inputs {
            if page.requested_url != page.url {
                redirect_map.insert(page.requested_url.clone(), page.url.clone());
            }
            for hop in &page.redirect_targets {
                if hop != &page.url {
                    redirect_map.insert(hop.clone(), page.url.clone());
                }
            }
            pages.insert(page.url.clone(), page.clone());
        }

        for page in inputs {
            for target in &page.internal_links {
                let resolved = redirect_map.get(target).unwrap_or(target);
                incoming_links
                    .entry(resolved.clone())
                    .or_default()
                    .insert(page.url.clone());
            }
        }

        let bfs_click_depth = compute_bfs_click_depth(&pages, &redirect_map);

        Self {
            pages,
            redirect_map,
            incoming_links,
            bfs_click_depth,
            coverage_complete,
        }
    }

    /// Returns the shortest BFS click-depth from the home/seed page to `url`, if reachable.
    #[must_use]
    pub fn click_depth(&self, url: &str) -> Option<usize> {
        let resolved = self.redirect_map.get(url).map_or(url, String::as_str);
        self.bfs_click_depth.get(resolved).copied()
    }
}

fn compute_bfs_click_depth(
    pages: &BTreeMap<String, GraphPageInput>,
    redirect_map: &BTreeMap<String, String>,
) -> BTreeMap<String, usize> {
    let mut depths = BTreeMap::new();
    let home_url = pages
        .values()
        .filter(|p| {
            p.depth == 0
                || url::Url::parse(&p.url).is_ok_and(|u| u.path() == "/" || u.path().is_empty())
        })
        .min_by_key(|p| (p.depth, p.url.as_str()))
        .map(|p| p.url.clone());

    let Some(start) = home_url else {
        return depths;
    };

    let mut queue = VecDeque::new();
    depths.insert(start.clone(), 0usize);
    queue.push_back(start);

    while let Some(curr) = queue.pop_front() {
        let curr_depth = depths[&curr];
        let Some(page) = pages.get(&curr) else {
            continue;
        };
        for target in &page.internal_links {
            let resolved = redirect_map.get(target).unwrap_or(target);
            if pages.contains_key(resolved) && !depths.contains_key(resolved) {
                depths.insert(resolved.clone(), curr_depth + 1);
                queue.push_back(resolved.clone());
            }
        }
    }

    depths
}

/// All graph-level rule identifiers emitted across `Netz`, `Such`, `Struktur` and `Inhalts`.
pub const ALL_GRAPH_RULES: &[&str] = &[
    RULE_BROKEN_INTERNAL_LINKS,
    RULE_LINKS_TO_REDIRECTS,
    RULE_LINKS_TO_NON_INDEXABLE,
    RULE_BROKEN_ANCHORS,
    RULE_ORPHAN_CANDIDATES,
    RULE_CANONICAL_GRAPH,
    RULE_HREFLANG_RECIPROCITY,
    RULE_HREFLANG_TARGETS,
    RULE_DUPLICATE_METADATA,
    RULE_ENTITY_CONFLICTS,
    RULE_DANGLING_ENTITIES,
    RULE_DEEP_CRAWL_DEPTH,
    RULE_SITEMAP_NON_INDEXABLE,
    RULE_EXCESSIVE_INTERNAL_REDIRECTS,
    RULE_CRAWL_TRAP_CANDIDATE,
    RULE_SHARED_FAILED_DEPENDENCY,
    RULE_THIRD_PARTY_CONCENTRATION,
    RULE_TRAILING_SLASH_INCONSISTENCY,
    RULE_HTTP_HTTPS_MIXED_PAGES,
    RULE_HEAVY_SHARED_ASSET,
    RULE_NEAR_DUPLICATE_SIMHASH,
    RULE_EXACT_DUPLICATE_CONTENT,
    RULE_SLUG_CONVENTION,
    RULE_LOCAL_BUSINESS_PER_PAGE,
    RULE_ENTITY_IDENTITY,
    RULE_SITE_WEAK_CACHING,
    RULE_ANCHOR_MISMATCH,
    RULE_OVERSIZED_JS,
    RULE_OVERSIZED_IMAGES,
    RULE_DEAD_END_PAGES,
    RULE_RESOURCE_BLAST_RADIUS,
    RULE_SENSITIVE_ROUTE_DISCOVERED,
];

fn unavailable_graph_results(reason: &str) -> Vec<AnalyserResult> {
    let netz_rules = [
        RULE_BROKEN_INTERNAL_LINKS,
        RULE_LINKS_TO_REDIRECTS,
        RULE_ORPHAN_CANDIDATES,
        RULE_DEEP_CRAWL_DEPTH,
        RULE_EXCESSIVE_INTERNAL_REDIRECTS,
        RULE_CRAWL_TRAP_CANDIDATE,
        RULE_SHARED_FAILED_DEPENDENCY,
        RULE_THIRD_PARTY_CONCENTRATION,
        RULE_HEAVY_SHARED_ASSET,
        RULE_SITE_WEAK_CACHING,
        RULE_OVERSIZED_JS,
        RULE_OVERSIZED_IMAGES,
        RULE_DEAD_END_PAGES,
        RULE_RESOURCE_BLAST_RADIUS,
        RULE_SENSITIVE_ROUTE_DISCOVERED,
    ];
    let such_rules = [
        RULE_LINKS_TO_NON_INDEXABLE,
        RULE_CANONICAL_GRAPH,
        RULE_HREFLANG_RECIPROCITY,
        RULE_HREFLANG_TARGETS,
        RULE_ENTITY_CONFLICTS,
        RULE_DANGLING_ENTITIES,
        RULE_SITEMAP_NON_INDEXABLE,
        RULE_TRAILING_SLASH_INCONSISTENCY,
        RULE_HTTP_HTTPS_MIXED_PAGES,
        RULE_SLUG_CONVENTION,
        RULE_LOCAL_BUSINESS_PER_PAGE,
        RULE_ENTITY_IDENTITY,
    ];
    let str_rules = [RULE_BROKEN_ANCHORS, RULE_ANCHOR_MISMATCH];
    let inh_rules = [
        RULE_DUPLICATE_METADATA,
        RULE_NEAR_DUPLICATE_SIMHASH,
        RULE_EXACT_DUPLICATE_CONTENT,
    ];
    let make = |dwarf_id, rules: &[&'static str]| AnalyserResult {
        dwarf_id,
        findings: Vec::new(),
        checks: rules
            .iter()
            .map(|r| {
                crate::domain::CheckStatus::unavailable(
                    *r,
                    crate::domain::EvidenceLevel::Source,
                    reason.to_owned(),
                )
            })
            .collect(),
    };
    vec![
        make(DwarfId::Netz, &netz_rules),
        make(DwarfId::Such, &such_rules),
        make(DwarfId::Struktur, &str_rules),
        make(DwarfId::Inhalts, &inh_rules),
    ]
}

fn merge_site_results(results: &mut Vec<AnalyserResult>, site_results: Vec<AnalyserResult>) {
    for mut site_res in site_results {
        if let Some(existing) = results.iter_mut().find(|r| r.dwarf_id == site_res.dwarf_id) {
            existing.findings.append(&mut site_res.findings);
            existing.checks.append(&mut site_res.checks);
        } else {
            results.push(site_res);
        }
    }
}

/// Evaluates all Application Graph rules across `graph`, grouped by responsible dwarf.
#[must_use]
pub fn analyse(graph: &ApplicationGraph) -> Vec<AnalyserResult> {
    analyse_with_site_evidence(graph, None, &[], None)
}

/// Like [`analyse`], additionally feeding origin-level `robots.txt`, sitemap and probe
/// evidence to the site-wide rules. Missing evidence makes those rules silent, never passing.
#[must_use]
pub fn analyse_with_site_evidence(
    graph: &ApplicationGraph,
    robots_evidence: Option<&crate::discovery::robots::RobotsEvidence>,
    sitemap_evidences: &[crate::discovery::sitemap::SitemapEvidence],
    origin_probes: Option<&crate::collection::OriginProbes>,
) -> Vec<AnalyserResult> {
    let mut netz_findings = Vec::new();
    let mut netz_checks = Vec::new();
    let mut such_findings = Vec::new();
    let mut such_checks = Vec::new();
    let mut str_findings = Vec::new();
    let mut str_checks = Vec::new();
    let mut inh_findings = Vec::new();
    let mut inh_checks = Vec::new();

    if graph.pages.is_empty() {
        let mut results = unavailable_graph_results("no pages observed in application graph");
        merge_site_results(
            &mut results,
            crate::analysis::site_rules::analyse_graph_with_site_evidence(
                graph,
                robots_evidence,
                sitemap_evidences,
                origin_probes,
            ),
        );
        return results;
    }

    check_broken_internal_links(graph, &mut netz_findings, &mut netz_checks);
    check_links_to_redirects(graph, &mut netz_findings, &mut netz_checks);
    check_orphan_candidates(graph, &mut netz_findings, &mut netz_checks);
    check_deep_crawl_depth(graph, &mut netz_findings, &mut netz_checks);
    check_excessive_internal_redirects(graph, &mut netz_findings, &mut netz_checks);
    check_crawl_trap_candidates(graph, &mut netz_findings, &mut netz_checks);
    check_resource_graph_dependencies(graph, &mut netz_findings, &mut netz_checks);
    check_heavy_shared_assets(graph, &mut netz_findings, &mut netz_checks);
    check_site_weak_caching(graph, &mut netz_findings, &mut netz_checks);
    check_oversized_js_and_images(graph, &mut netz_findings, &mut netz_checks);
    check_resource_blast_radius(graph, &mut netz_findings, &mut netz_checks);
    check_dead_end_pages(graph, &mut netz_findings, &mut netz_checks);
    check_sensitive_routes_discovered(graph, &mut netz_findings, &mut netz_checks);
    check_anchor_mismatch(graph, &mut such_findings, &mut such_checks);

    check_links_to_non_indexable(graph, &mut such_findings, &mut such_checks);
    check_canonical_graph(graph, &mut such_findings, &mut such_checks);
    check_hreflang_reciprocity(graph, &mut such_findings, &mut such_checks);
    check_hreflang_targets(graph, &mut such_findings, &mut such_checks);
    check_entity_graph(graph, &mut such_findings, &mut such_checks);
    check_local_business_per_page(graph, &mut such_findings, &mut such_checks);
    check_entity_identity_graph(graph, &mut such_findings, &mut such_checks);
    check_sitemap_non_indexable(graph, &mut such_findings, &mut such_checks);
    check_trailing_slash_and_scheme_consistency(graph, &mut such_findings, &mut such_checks);
    check_slug_convention_consistency(graph, &mut such_findings, &mut such_checks);

    check_broken_anchors(graph, &mut str_findings, &mut str_checks);
    check_duplicate_metadata(graph, &mut inh_findings, &mut inh_checks);
    check_near_duplicate_simhash(graph, &mut inh_findings, &mut inh_checks);

    let mut results = vec![
        AnalyserResult {
            dwarf_id: DwarfId::Netz,
            findings: netz_findings,
            checks: netz_checks,
        },
        AnalyserResult {
            dwarf_id: DwarfId::Such,
            findings: such_findings,
            checks: such_checks,
        },
        AnalyserResult {
            dwarf_id: DwarfId::Struktur,
            findings: str_findings,
            checks: str_checks,
        },
        AnalyserResult {
            dwarf_id: DwarfId::Inhalts,
            findings: inh_findings,
            checks: inh_checks,
        },
    ];

    merge_site_results(
        &mut results,
        crate::analysis::site_rules::analyse_graph_with_site_evidence(
            graph,
            robots_evidence,
            sitemap_evidences,
            origin_probes,
        ),
    );

    results
}

#[cfg(test)]
mod tests;
