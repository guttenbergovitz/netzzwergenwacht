//! Site-wide deterministic rule framework over a typed [`PageFeaturesTable`].
//!
//! Provides a trait-based [`SiteRule`] abstraction and [`SiteRuleRegistry`]
//! for cross-page checks that evaluate aggregate distributions, consistency,
//! and structural patterns across all observed pages in a crawl or patrol.

mod rules;

use crate::analysis::document::DocumentObservations;
use crate::analysis::graph::{ApplicationGraph, GraphPageInput};
use crate::brigade::DwarfId;
use crate::discovery::PageType;
use crate::domain::{
    AnalyserResult, CheckStatus, Confidence, EvidenceLevel, EvidenceRef, Finding, FindingCategory,
    FindingFingerprint, FindingKind, HttpEvidence, RuleId, Severity,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use self::rules::SiteContactPageRule;
pub use self::rules::SiteExpectedSchemaTypeRule;
pub use self::rules::SiteLanguageConsistencyRule;
pub use self::rules::SiteLlmsTxtRule;
pub use self::rules::SiteMarkdownResponseRule;
pub use self::rules::SiteMissingDescriptionPatternRule;
pub use self::rules::SiteOriginProbesRule;
pub use self::rules::SiteRobotsAiPolicyRule;
pub use self::rules::SiteSitemapCoverageRule;
pub use self::rules::SiteSitemapHygieneRule;
pub use self::rules::SiteSitemapLastmodChurnRule;
pub use self::rules::SiteTemplateConsistencyRule;
pub use self::rules::SiteThinPageConcentrationRule;
pub use self::rules::TemplateCluster;
pub use self::rules::cluster_templates;

/// Rule ID for site-wide declared `<html lang>` consistency checks.
pub const RULE_SITE_LANGUAGE_CONSISTENCY: &str = "site.i18n.language_consistency";

/// Rule ID for site-wide missing meta description pattern detection.
pub const RULE_SITE_MISSING_DESCRIPTION_PATTERN: &str = "site.seo.missing_meta_description_pattern";

/// Rule ID for site-wide thin-page concentration detection.
pub const RULE_SITE_THIN_PAGE_CONCENTRATION: &str = "site.content.thin_page_concentration";

/// Rule ID for `robots.txt` AI crawler policy observations.
pub const RULE_SITE_ROBOTS_AI_POLICY: &str = "site.robots.ai_crawler_policy";

/// Rule ID for sitemap foreign-origin and duplicate URL hygiene.
pub const RULE_SITE_SITEMAP_HYGIENE: &str = "site.sitemap.hygiene";

/// Rule ID for origin probe findings (exposed files, `security.txt`).
pub const RULE_SITE_ORIGIN_PROBES: &str = "site.origin.well_known_probes";

/// Rule identifier for `llms.txt` well-formedness validation.
pub const RULE_SITE_LLMS_TXT: &str = "site.origin.llms_txt";

/// Rule identifier for `Accept: text/markdown` content-negotiation support.
pub const RULE_SITE_MARKDOWN_RESPONSE: &str = "site.ax.markdown_response";

/// Rule identifier for indexable crawled pages absent from `sitemap.xml`.
pub const RULE_SITE_SITEMAP_COVERAGE: &str = "site.sitemap.coverage";

/// Rule identifier for synthetic identical `<lastmod>` build-date churn in `sitemap.xml`.
pub const RULE_SITE_SITEMAP_LASTMOD_CHURN: &str = "site.sitemap.lastmod_churn";

/// Rule identifier for missing contact page discovery across crawled pages.
pub const RULE_SITE_CONTACT_PAGE: &str = "site.trust.contact_page";

/// Rule identifier for high-confidence page types lacking expected Schema.org markup.
pub const RULE_SITE_EXPECTED_SCHEMA_TYPE: &str = "site.schema.expected_type";

/// Rule ID for template-level metadata consistency within a chrome cluster.
pub const RULE_SITE_TEMPLATE_CONSISTENCY: &str = "site.seo.template_metadata_consistency";

/// Deterministic page-type classification paired with confidence and supporting signals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageTypeClassification {
    /// Assigned functional page type.
    pub page_type: PageType,
    /// Discrete confidence level for the classification.
    pub confidence: Confidence,
    /// Signal strength score in basis points (`0..=10_000`).
    pub score_bps: u16,
    /// Deterministic signals contributing to this classification.
    pub signals: Vec<String>,
}

impl Default for PageTypeClassification {
    fn default() -> Self {
        Self {
            page_type: PageType::Unknown,
            confidence: Confidence::Low,
            score_bps: 2_000,
            signals: Vec::new(),
        }
    }
}

/// Compact per-page feature vector used by [`SiteRule`] implementations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageFeatures {
    /// Normalised final page URL.
    pub url: String,
    /// Originally requested URL before redirects.
    pub requested_url: String,
    /// HTTP status code, if captured.
    pub status_code: Option<u16>,
    /// Crawl or BFS hop depth from seed (`0` = seed).
    pub depth: usize,
    /// Shortest BFS click-depth from home following internal links, if reachable.
    #[serde(default)]
    pub bfs_click_depth: Option<usize>,
    /// Whether this URL was present in `sitemap.xml`.
    pub in_sitemap: bool,
    /// Whether the page is indexable (HTTP 200 and not `noindex`).
    pub indexable: bool,
    /// Trimmed `<title>`, if present.
    pub title: Option<String>,
    /// Trimmed `<meta name="description">`, if present.
    pub meta_description: Option<String>,
    /// Resolved `<link rel="canonical">` URL, if declared.
    pub canonical_url: Option<String>,
    /// Declared `<html lang="...">` primary value, if present.
    pub lang: Option<String>,
    /// Visible word count extracted from `<body>`, if measured.
    pub word_count: Option<usize>,
    /// Count of resolved internal links originating from this page.
    pub internal_link_count: usize,
    /// Count of `hreflang` alternate declarations on this page.
    pub hreflang_count: usize,
    /// Distinct-shingle `SimHash` of primary content, if available.
    pub text_simhash: Option<u64>,
    /// Schema.org `@type` names observed in JSON-LD on this page.
    pub schema_types: Vec<String>,
    /// Optional 64-bit chrome fingerprint for template clustering.
    #[serde(default)]
    pub chrome_fingerprint: Option<u64>,
    /// Deterministic page-type classification with confidence.
    #[serde(default)]
    pub classification: PageTypeClassification,
}

impl PageFeatures {
    /// Projects a [`GraphPageInput`] into a [`PageFeatures`] row.
    #[must_use]
    pub fn from_graph_page(page: &GraphPageInput) -> Self {
        let mut schema_types: Vec<String> = page
            .entities
            .iter()
            .flat_map(|e| e.entity_types.iter().cloned())
            .collect();
        schema_types.sort();
        schema_types.dedup();
        let mut features = Self {
            url: page.url.clone(),
            requested_url: page.requested_url.clone(),
            status_code: page.status_code,
            depth: page.depth,
            bfs_click_depth: None,
            in_sitemap: page.in_sitemap,
            indexable: page.indexable,
            title: page.title.clone(),
            meta_description: page.meta_description.clone(),
            canonical_url: page.canonical_url.clone(),
            lang: page.lang.clone(),
            word_count: page.word_count,
            internal_link_count: page.internal_links.len(),
            hreflang_count: page.hreflangs.len(),
            text_simhash: page.text_simhash,
            schema_types,
            chrome_fingerprint: page.chrome_fingerprint,
            classification: PageTypeClassification::default(),
        };
        features.classification = classify_page_features(&features, false);
        features
    }

    /// Constructs a [`PageFeatures`] row directly from HTTP and DOM observations.
    #[must_use]
    pub fn from_http_and_doc(
        requested_url: &str,
        http: &HttpEvidence,
        obs: &DocumentObservations,
        depth: usize,
        in_sitemap: bool,
    ) -> Self {
        let meta_noindex = obs
            .meta_robots
            .as_deref()
            .is_some_and(|v| v.to_ascii_lowercase().contains("noindex"));
        let indexable = http.status_code == 200 && !meta_noindex;
        let mut schema_types: Vec<String> =
            crate::analysis::schema::extract_entities(&obs.json_ld_blocks)
                .entities
                .into_iter()
                .flat_map(|e| e.entity_types)
                .collect();
        schema_types.sort();
        schema_types.dedup();

        let mut features = Self {
            url: http.final_url.clone(),
            requested_url: requested_url.to_owned(),
            status_code: Some(http.status_code),
            depth,
            bfs_click_depth: None,
            in_sitemap,
            indexable,
            title: obs.title.clone(),
            meta_description: obs.meta_description.clone(),
            canonical_url: obs.canonical_url.clone(),
            lang: obs.html_lang.clone(),
            word_count: Some(obs.visible_word_count),
            internal_link_count: obs.links.len(),
            hreflang_count: obs.hreflangs.len(),
            text_simhash: crate::analysis::graph::compute_text_simhash(&obs.main_content_text),
            schema_types,
            chrome_fingerprint: obs.chrome_fingerprint,
            classification: PageTypeClassification::default(),
        };
        features.classification = classify_page_features(&features, !obs.form_controls.is_empty());
        features
    }
}

fn path_has_segment(path: &str, segment: &str) -> bool {
    path.split('/').any(|part| part == segment)
}

/// Classifies a page from [`PageFeatures`] and optional form presence, returning
/// a deterministic [`PageTypeClassification`] with confidence and signal provenance.
#[must_use]
#[derive(Clone, Copy)]
struct TwoSignalSpec<'a> {
    page_type: PageType,
    primary_hit: bool,
    primary_signal: &'a str,
    secondary_hit: bool,
    secondary_signal: &'a str,
    both_bps: u16,
    primary_only_bps: u16,
    secondary_only_bps: u16,
}

fn two_signal_classification(spec: TwoSignalSpec<'_>) -> Option<PageTypeClassification> {
    if !spec.primary_hit && !spec.secondary_hit {
        return None;
    }
    let mut signals = Vec::new();
    if spec.primary_hit {
        signals.push(spec.primary_signal.to_owned());
    }
    if spec.secondary_hit {
        signals.push(spec.secondary_signal.to_owned());
    }
    let (confidence, score_bps) = match (spec.primary_hit, spec.secondary_hit) {
        (true, true) => (Confidence::High, spec.both_bps),
        (true, false) => (Confidence::Medium, spec.primary_only_bps),
        (false, true) => (Confidence::Medium, spec.secondary_only_bps),
        (false, false) => return None,
    };
    Some(PageTypeClassification {
        page_type: spec.page_type,
        confidence,
        score_bps,
        signals,
    })
}

/// Classifies a page from [`PageFeatures`] and optional form presence, returning
/// a deterministic [`PageTypeClassification`] with confidence and signal provenance.
#[must_use]
pub fn classify_page_features(
    features: &PageFeatures,
    has_form_controls: bool,
) -> PageTypeClassification {
    let path = url::Url::parse(&features.url).map_or_default(|u| u.path().to_ascii_lowercase());

    if path == "/" || path.is_empty() {
        return PageTypeClassification {
            page_type: PageType::Homepage,
            confidence: Confidence::High,
            score_bps: 9_500,
            signals: vec!["url:root_path".to_owned()],
        };
    }

    let has_schema = |candidates: &[&str]| -> bool {
        features
            .schema_types
            .iter()
            .any(|t| candidates.iter().any(|c| t.eq_ignore_ascii_case(c)))
    };

    if ["login", "signin", "auth", "register", "signup"]
        .iter()
        .any(|seg| path_has_segment(&path, seg))
    {
        return two_signal_classification(TwoSignalSpec {
            page_type: PageType::Auth,
            primary_hit: true,
            primary_signal: "url:auth_segment",
            secondary_hit: has_form_controls,
            secondary_signal: "dom:form_controls",
            both_bps: 9_200,
            primary_only_bps: 7_500,
            secondary_only_bps: 7_500,
        })
        .unwrap_or_default();
    }

    if [
        "privacy",
        "terms",
        "legal",
        "imprint",
        "impressum",
        "datenschutz",
        "gdpr",
    ]
    .iter()
    .any(|seg| path_has_segment(&path, seg))
    {
        return PageTypeClassification {
            page_type: PageType::Legal,
            confidence: Confidence::High,
            score_bps: 9_000,
            signals: vec!["url:legal_segment".to_owned()],
        };
    }

    if let Some(cls) = two_signal_classification(TwoSignalSpec {
        page_type: PageType::Contact,
        primary_hit: path_has_segment(&path, "contact") || path_has_segment(&path, "kontakt"),
        primary_signal: "url:contact_segment",
        secondary_hit: has_schema(&["ContactPage"]),
        secondary_signal: "schema:ContactPage",
        both_bps: 9_500,
        primary_only_bps: 7_800,
        secondary_only_bps: 7_800,
    })
    .or_else(|| {
        two_signal_classification(TwoSignalSpec {
            page_type: PageType::Support,
            primary_hit: ["help", "support", "faq", "docs"]
                .iter()
                .any(|seg| path_has_segment(&path, seg)),
            primary_signal: "url:support_segment",
            secondary_hit: has_schema(&["FAQPage", "QAPage", "HowTo"]),
            secondary_signal: "schema:support_type",
            both_bps: 9_400,
            primary_only_bps: 7_600,
            secondary_only_bps: 7_600,
        })
    }) {
        return cls;
    }

    if has_form_controls {
        return PageTypeClassification {
            page_type: PageType::Form,
            confidence: Confidence::Medium,
            score_bps: 7_200,
            signals: vec!["dom:form_controls".to_owned()],
        };
    }

    classify_content_or_listing(features, &has_schema)
}

fn classify_content_or_listing(
    features: &PageFeatures,
    has_schema: &dyn Fn(&[&str]) -> bool,
) -> PageTypeClassification {
    if let Some(cls) = two_signal_classification(TwoSignalSpec {
        page_type: PageType::Article,
        primary_hit: has_schema(&["Article", "BlogPosting", "NewsArticle", "TechArticle"]),
        primary_signal: "schema:article_type",
        secondary_hit: features.word_count.is_some_and(|wc| wc >= 250),
        secondary_signal: "content:word_count>=250",
        both_bps: 9_200,
        primary_only_bps: 7_600,
        secondary_only_bps: 6_500,
    }) {
        return cls;
    }

    two_signal_classification(TwoSignalSpec {
        page_type: PageType::Listing,
        primary_hit: has_schema(&["CollectionPage", "SearchResultsPage", "ItemList"]),
        primary_signal: "schema:listing_type",
        secondary_hit: features.internal_link_count >= 15,
        secondary_signal: "links:internal>=15",
        both_bps: 9_000,
        primary_only_bps: 6_800,
        secondary_only_bps: 6_800,
    })
    .unwrap_or_default()
}

/// Deterministic, URL-indexed table of [`PageFeatures`] across a site crawl.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageFeaturesTable {
    rows: BTreeMap<String, PageFeatures>,
}

impl PageFeaturesTable {
    /// Builds a [`PageFeaturesTable`] from an [`ApplicationGraph`].
    #[must_use]
    pub fn from_graph(graph: &ApplicationGraph) -> Self {
        let rows = graph
            .pages
            .iter()
            .map(|(url, page)| {
                let mut features = PageFeatures::from_graph_page(page);
                features.bfs_click_depth = graph.click_depth(url);
                (url.clone(), features)
            })
            .collect();
        Self { rows }
    }

    /// Builds a [`PageFeaturesTable`] from an iterator of [`PageFeatures`].
    #[must_use]
    pub fn from_pages(pages: impl IntoIterator<Item = PageFeatures>) -> Self {
        let mut rows = BTreeMap::new();
        for page in pages {
            rows.insert(page.url.clone(), page);
        }
        Self { rows }
    }

    /// Number of pages in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` when the table contains no pages.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Looks up a page row by final URL.
    #[must_use]
    pub fn get(&self, url: &str) -> Option<&PageFeatures> {
        self.rows.get(url)
    }

    /// Iterates over all page rows in deterministic URL order.
    pub fn iter(&self) -> impl Iterator<Item = &PageFeatures> {
        self.rows.values()
    }

    /// Iterates over indexable page rows in deterministic URL order.
    pub fn indexable_pages(&self) -> impl Iterator<Item = &PageFeatures> {
        self.rows.values().filter(|p| p.indexable)
    }
}

/// Read-only context supplied to every [`SiteRule`] evaluation.
pub struct SiteRuleContext<'a> {
    /// Typed per-page feature table.
    pub pages: &'a PageFeaturesTable,
    /// Optional full [`ApplicationGraph`] when graph topology is available.
    pub graph: Option<&'a ApplicationGraph>,
    /// Whether all discovered internal URLs were inspected.
    pub coverage_complete: bool,
    /// Optional structured `/robots.txt` evidence collected for the origin.
    pub robots_evidence: Option<&'a crate::discovery::robots::RobotsEvidence>,
    /// Structured `sitemap.xml` evidence collected for the origin.
    pub sitemap_evidences: &'a [crate::discovery::sitemap::SitemapEvidence],
    /// Optional origin-level probes (`soft_404_baseline`, `/.well-known/security.txt`, `/llms.txt`).
    pub origin_probes: Option<&'a crate::collection::OriginProbes>,
}

/// Deterministic cross-page rule operating over [`SiteRuleContext`].
pub trait SiteRule: Send + Sync {
    /// Stable rule identifier (e.g. `"site.i18n.language_consistency"`).
    fn id(&self) -> &'static str;

    /// Responsible dwarf in **Die Zwergenbrigade**.
    fn dwarf(&self) -> DwarfId;

    /// Evaluates the rule against `ctx`, appending findings and check statuses.
    fn evaluate(
        &self,
        ctx: &SiteRuleContext<'_>,
        findings: &mut Vec<Finding>,
        checks: &mut Vec<CheckStatus>,
    );
}

/// Registry and runner for deterministic [`SiteRule`] implementations.
#[derive(Default)]
pub struct SiteRuleRegistry {
    rules: Vec<Box<dyn SiteRule>>,
}

impl SiteRuleRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Creates a registry populated with all built-in site-wide rules.
    #[must_use]
    pub fn with_default_rules() -> Self {
        let mut registry = Self::new();
        registry.register(Box::new(SiteLanguageConsistencyRule));
        registry.register(Box::new(SiteMissingDescriptionPatternRule));
        registry.register(Box::new(SiteThinPageConcentrationRule));
        registry.register(Box::new(SiteTemplateConsistencyRule));
        registry.register(Box::new(SiteRobotsAiPolicyRule));
        registry.register(Box::new(SiteSitemapHygieneRule));
        registry.register(Box::new(SiteOriginProbesRule));
        registry.register(Box::new(SiteLlmsTxtRule));
        registry.register(Box::new(SiteMarkdownResponseRule));
        registry.register(Box::new(SiteSitemapCoverageRule));
        registry.register(Box::new(SiteSitemapLastmodChurnRule));
        registry.register(Box::new(SiteContactPageRule));
        registry.register(Box::new(SiteExpectedSchemaTypeRule));
        registry
    }

    /// Registers an additional [`SiteRule`].
    pub fn register(&mut self, rule: Box<dyn SiteRule>) {
        self.rules.push(rule);
    }

    /// Returns the registered rule identifiers in evaluation order.
    #[must_use]
    pub fn rule_ids(&self) -> Vec<&'static str> {
        self.rules.iter().map(|r| r.id()).collect()
    }

    /// Evaluates all registered rules over `ctx`, grouping outputs by [`DwarfId`].
    #[must_use]
    pub fn evaluate_all(&self, ctx: &SiteRuleContext<'_>) -> Vec<AnalyserResult> {
        let mut grouped: BTreeMap<DwarfId, (Vec<Finding>, Vec<CheckStatus>)> = BTreeMap::new();
        for rule in &self.rules {
            let entry = grouped.entry(rule.dwarf()).or_default();
            rule.evaluate(ctx, &mut entry.0, &mut entry.1);
        }
        grouped
            .into_iter()
            .map(|(dwarf_id, (findings, checks))| AnalyserResult {
                dwarf_id,
                findings,
                checks,
            })
            .collect()
    }
}

/// Convenience helper that evaluates the default [`SiteRuleRegistry`] over `graph`.
#[must_use]
pub fn analyse_graph(graph: &ApplicationGraph) -> Vec<AnalyserResult> {
    analyse_graph_with_site_evidence(graph, None, &[], None)
}

/// Evaluates the default [`SiteRuleRegistry`] over `graph` together with
/// origin-level `robots.txt`, `sitemap.xml`, and well-known probe evidence.
#[must_use]
pub fn analyse_graph_with_site_evidence(
    graph: &ApplicationGraph,
    robots_evidence: Option<&crate::discovery::robots::RobotsEvidence>,
    sitemap_evidences: &[crate::discovery::sitemap::SitemapEvidence],
    origin_probes: Option<&crate::collection::OriginProbes>,
) -> Vec<AnalyserResult> {
    if graph.pages.is_empty() {
        let mut grouped: BTreeMap<DwarfId, Vec<CheckStatus>> = BTreeMap::new();
        for rule in SiteRuleRegistry::with_default_rules().rules {
            grouped
                .entry(rule.dwarf())
                .or_default()
                .push(CheckStatus::unavailable(
                    rule.id(),
                    EvidenceLevel::Source,
                    "no pages observed in application graph".to_owned(),
                ));
        }
        return grouped
            .into_iter()
            .map(|(dwarf_id, checks)| AnalyserResult {
                dwarf_id,
                findings: Vec::new(),
                checks,
            })
            .collect();
    }
    let table = PageFeaturesTable::from_graph(graph);
    let ctx = SiteRuleContext {
        pages: &table,
        graph: Some(graph),
        coverage_complete: graph.coverage_complete,
        robots_evidence,
        sitemap_evidences,
        origin_probes,
    };
    SiteRuleRegistry::with_default_rules().evaluate_all(&ctx)
}

/// Builds a deterministic origin-level finding backed by a single evidence reference.
fn origin_finding(
    rule_id: &str,
    category: FindingCategory,
    severity: Severity,
    title: String,
    summary: String,
    evidence: EvidenceRef,
    remediation: &str,
) -> Finding {
    Finding {
        fingerprint: FindingFingerprint::default(),
        rule_id: RuleId::new(rule_id.to_owned()),
        category,
        evidence_level: EvidenceLevel::Source,
        kind: FindingKind::Deterministic,
        severity,
        confidence: Confidence::High,
        title,
        summary,
        evidence_refs: vec![evidence],
        remediation: Some(remediation.to_owned()),
    }
}

#[cfg(test)]
mod tests;
