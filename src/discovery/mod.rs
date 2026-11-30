//! Bounded adaptive crawling, page classification, and systemic issue clustering.
//!
//! Implements Milestone C application-level discovery: resolves same-origin
//! links from [`DocumentObservations`], classifies representative [`PageType`]s,
//! tracks explicit [`PageCrawlStatus`] for every discovered URL, and clusters
//! recurring findings across pages into [`SystemicIssue`]s.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

mod crawl;
pub mod frontier;
pub mod resources;
pub mod robots;
pub mod sitemap;

pub use crawl::sample_browser_on_crawl;
pub use frontier::DiscoverySource;
pub use resources::{
    PageResourceEdge, ResourceCoverage, ResourceKind, ResourceObservation, ResourceStatus,
};
pub use robots::RobotsOutcome;
pub use sitemap::{SitemapEvidence, SitemapKind};

use crate::analysis::document::DocumentObservations;
use crate::analysis::graph::GraphPageInput;
use crate::analysis::{AuditReport, header_value};
use crate::brigade::DwarfId;
use crate::collection;
use crate::domain::{
    AnalyserResult, AuditTarget, CheckStatus, CollectorOutcome, Confidence, EvidenceRef,
    ExecutionBudget, Origin, RuleId, Severity, TargetPolicy,
};

/// Severity assumed for systemic clusters deserialised from reports that predate attribution.
fn legacy_severity() -> Severity {
    Severity::Info
}

/// Owning specialist assumed for systemic clusters deserialised from reports that predate attribution.
fn legacy_dwarf() -> DwarfId {
    DwarfId::Kommandant
}

/// Representative page category inferred from URL path and document signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageType {
    /// Root landing page (`/`).
    Homepage,
    /// Authentication / login entry point.
    Auth,
    /// Legal, privacy, terms, or imprint page.
    Legal,
    /// Contact or enquiry page.
    Contact,
    /// Help, FAQ, or support documentation.
    Support,
    /// Page containing interactive form controls.
    Form,
    /// Long-form editorial / blog / article page.
    Article,
    /// Listing or catalogue page.
    Listing,
    /// Unclassified page type.
    Unknown,
}

/// Explicit crawl coverage status for each discovered URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageCrawlStatus {
    /// Page was fetched and analysed completely.
    Investigated,
    /// Page was fetched with partial/truncated evidence.
    PartiallyInvestigated,
    /// Page was not re-fetched because fresh prior evidence was reused.
    ReusedEvidence,
    /// Page was discovered but skipped due to [`CrawlBudget`].
    SkippedBudget,
    /// Page was excluded by origin robots rules or scope policy.
    Excluded,
    /// Page failed collection or was unreachable.
    Unreachable,
    /// Page was discovered but its inspection outcome is not yet determined.
    Unknown,
}

/// Record of a discovered URL and its crawl outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPage {
    /// Normalised target URL.
    pub url: AuditTarget,
    /// Inferred page type (if investigated).
    pub page_type: PageType,
    /// BFS hop depth from the seed URL.
    pub depth: usize,
    /// Explicit crawl outcome.
    pub status: PageCrawlStatus,
}

/// Resource bounds governing bounded multi-page crawling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlBudget {
    /// Maximum number of pages to fetch and analyse.
    pub max_pages: usize,
    /// Maximum link-following depth from seed URL (`0` = seed only).
    pub max_depth: usize,
    /// End-to-end wall-clock crawl deadline.
    pub max_duration: Duration,
}

impl Default for CrawlBudget {
    fn default() -> Self {
        Self {
            max_pages: 10,
            max_depth: 2,
            max_duration: Duration::from_secs(60),
        }
    }
}

/// Epistemic classification of a cross-page systemic cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemicClassification {
    /// Same rule fired on multiple pages without proven shared origin.
    RepeatedRuleOccurrence,
    /// Pattern across multiple page types suggests a shared template/component.
    SuspectedSharedTemplate,
    /// Server-level header/transport rule suggests shared configuration.
    SuspectedCommonConfiguration,
    /// Confirmed common cause backed by explicit shared-asset/config evidence.
    VerifiedCommonCause,
}

/// Cross-page systemic issue clustering repeated occurrences of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemicIssue {
    /// Stable cluster identifier.
    pub id: String,
    /// Recurring deterministic rule ID.
    pub rule_id: RuleId,
    /// Distinct URLs exhibiting this rule.
    pub affected_urls: Vec<String>,
    /// Distinct page types affected.
    pub affected_page_types: Vec<PageType>,
    /// Classification distinguishing recurrence from confirmed root cause.
    pub classification: SystemicClassification,
    /// Concise summary explaining the cross-page pattern.
    pub summary: String,
    /// Confidence that the finding recurs across the observed pages.
    pub recurrence_confidence: Confidence,
    /// Confidence that the occurrences share a single underlying cause.
    pub shared_cause_confidence: Confidence,
    /// Highest severity observed among the clustered occurrences.
    #[serde(default = "legacy_severity")]
    pub severity: Severity,
    /// Specialist that owns the recurring rule.
    #[serde(default = "legacy_dwarf")]
    pub dwarf_id: DwarfId,
}

/// Checks and findings a single specialist contributed to an application crawl.
///
/// Counts are accumulated from the per-page analyser results before those reports are discarded, so
/// the workbench can credit a dwarf with the work it performed without retaining every page report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwarfAnalysisTotal {
    /// Specialist identifier.
    pub dwarf_id: DwarfId,
    /// Checks the specialist evaluated across every analysed page.
    pub checks_evaluated: usize,
    /// Checks that produced a passing verdict.
    pub checks_passed: usize,
    /// Checks that produced a failing verdict.
    pub checks_failed: usize,
    /// Checks deliberately not evaluated on some page.
    pub checks_skipped: usize,
    /// Checks that could not be evaluated for lack of evidence.
    pub checks_unavailable: usize,
    /// Findings the specialist raised across every analysed page.
    pub findings_count: usize,
}

/// One deterministic finding retained from a page analysis.
///
/// The finding is retained verbatim (including its [`EvidenceRef`]s) rather than reduced to a
/// count, because a finding without its evidence cannot be inspected or defended later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageFinding {
    /// Stable rule identifier.
    pub rule_id: RuleId,
    /// Specialist that produced the finding.
    pub dwarf_id: DwarfId,
    /// Impact severity reported by the rule.
    pub severity: Severity,
    /// Confidence reported by the rule.
    pub confidence: Confidence,
    /// Concise human-readable title.
    pub title: String,
    /// Explanation grounded in the observed evidence.
    pub summary: String,
    /// Optional remediation guidance from the rule.
    pub remediation: Option<String>,
    /// References into the captured evidence for the page that produced the finding.
    pub evidence_refs: Vec<EvidenceRef>,
}

/// Deterministic diagnostics retained for one crawled page.
///
/// Retained so the workbench and later queries can inspect what was actually decided about a page,
/// including the observed HTTP status, the rule verdicts and every finding with its evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageDiagnostics {
    /// Page URL.
    pub url: String,
    /// HTTP status actually observed for the page, absent when no response was received.
    pub http_status: Option<u16>,
    /// Page category inferred during acquisition.
    pub page_type: PageType,
    /// Acquisition outcome for the page.
    pub status: PageCrawlStatus,
    /// Checks that produced a passing verdict.
    pub checks_passed: usize,
    /// Checks that produced a failing verdict.
    pub checks_failed: usize,
    /// Checks deliberately not evaluated.
    pub checks_skipped: usize,
    /// Checks that could not be evaluated for lack of evidence.
    pub checks_unavailable: usize,
    /// Findings raised for this page.
    pub findings: Vec<PageFinding>,
    /// Unique external `http(s)` `<a href>` link targets discovered on this page.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_links: Vec<String>,
}

impl PageDiagnostics {
    /// Projects one page's analyser output into retained diagnostics.
    ///
    /// `http_status` is absent when the page produced no response; it is never defaulted to a
    /// plausible value. A page with no analyser output keeps zeroed verdict counts, which is an
    /// observation about the analysis, not about the page.
    #[must_use]
    pub fn from_report(
        url: &str,
        http_status: Option<u16>,
        page_type: PageType,
        status: PageCrawlStatus,
        report: Option<&AuditReport>,
    ) -> Self {
        let mut diagnostics = Self {
            url: url.to_owned(),
            http_status,
            page_type,
            status,
            checks_passed: 0,
            checks_failed: 0,
            checks_skipped: 0,
            checks_unavailable: 0,
            findings: Vec::new(),
            external_links: Vec::new(),
        };
        let Some(report) = report else {
            return diagnostics;
        };
        for analyser in &report.analysers {
            for check in &analyser.checks {
                match check {
                    CheckStatus::Passed { .. } => {
                        diagnostics.checks_passed = diagnostics.checks_passed.saturating_add(1);
                    }
                    CheckStatus::Failed { .. } => {
                        diagnostics.checks_failed = diagnostics.checks_failed.saturating_add(1);
                    }
                    CheckStatus::Skipped { .. } => {
                        diagnostics.checks_skipped = diagnostics.checks_skipped.saturating_add(1);
                    }
                    CheckStatus::Unavailable { .. } => {
                        diagnostics.checks_unavailable =
                            diagnostics.checks_unavailable.saturating_add(1);
                    }
                }
            }
            for finding in &analyser.findings {
                diagnostics.findings.push(PageFinding {
                    rule_id: finding.rule_id.clone(),
                    dwarf_id: analyser.dwarf_id,
                    severity: finding.severity,
                    confidence: finding.confidence,
                    title: finding.title.clone(),
                    summary: finding.summary.clone(),
                    remediation: finding.remediation.clone(),
                    evidence_refs: finding.evidence_refs.clone(),
                });
            }
        }
        diagnostics
    }
}

/// Explicit acquisition accounting for one crawl.
///
/// Counts are observations about the crawl itself, never estimates. A URL is counted once, in the
/// state it reached: `discovered_urls` is the population, and the remaining counts partition it
/// into fetched, analysed, failed, skipped and cancelled. A crawl that did not acquire every
/// eligible URL reports `complete = false`; a partial crawl must not be presented as a full one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlCoverage {
    /// URLs observed during discovery, including those never acquired.
    pub discovered_urls: usize,
    /// URLs handed to an acquisition worker.
    pub fetched_urls: usize,
    /// URLs whose HTML was successfully analysed.
    pub analysed_urls: usize,
    /// URLs whose acquisition failed or was unreachable.
    pub failed_urls: usize,
    /// URLs left unacquired because a page, depth, time or queue bound was reached.
    pub skipped_budget_urls: usize,
    /// URLs whose acquisition was cancelled when the crawl deadline expired.
    pub cancelled_urls: usize,
    /// URLs whose acquisition was refused by the origin's robots exclusion rules.
    ///
    /// These URLs were discovered but never fetched. They are counted separately from budget
    /// skips because the reason for exclusion is the origin's policy, not our budget.
    pub robots_blocked_urls: usize,
    /// URLs whose prior evidence was reused without re-fetching.
    #[serde(default)]
    pub reused_evidence_urls: usize,
    /// URLs discovered whose final outcome remains unknown.
    #[serde(default)]
    pub unknown_urls: usize,
    /// How the robots exclusion file was obtained for the seed origin.
    pub robots: RobotsOutcome,
    /// Link discoveries rejected because the bounded frontier was full.
    pub queue_rejections: usize,
    /// Repeat discoveries of a URL already queued or acquired.
    pub duplicate_offers: usize,
    /// Configured page bound.
    pub max_pages: usize,
    /// Configured depth bound.
    pub max_depth: usize,
    /// Whether the crawl acquired every URL it discovered.
    pub complete: bool,
    /// Subresource accounting for this crawl, kept separate because a page-level bound and a
    /// resource-level bound are different limitations.
    #[serde(default)]
    pub resources: ResourceCoverage,
}

/// Progress notification emitted while a concurrent crawl is still running.
///
/// These are operational events, not evidence: they help an operator see that acquisition
/// is advancing and how far it has reached. Every count they carry is a count of work
/// already completed, so a progress report can never claim more than the crawl has done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrawlProgressEvent {
    /// A URL was admitted to the frontier.
    Discovered {
        /// Normalised URL.
        url: String,
        /// Link depth from the seed.
        depth: usize,
        /// How the URL was found.
        source: DiscoverySource,
    },
    /// A page finished acquisition and analysis.
    PageCompleted {
        /// Normalised URL.
        url: String,
        /// Final crawl status for this page.
        status: PageCrawlStatus,
        /// Pages that have reached a final status so far.
        completed_pages: usize,
        /// Of those, pages whose HTML was analysed.
        analysed_pages: usize,
        /// Of those, pages that could not be acquired.
        failed_pages: usize,
    },
    /// A recoverable checkpoint or evidence-store operation failed.
    InternalError {
        /// Plain, operator-visible failure description.
        message: String,
    },
}

/// Crawling strategy governing how page discovery acquires DOM links and routes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrawlStrategy {
    /// Fast source-level HTTP reconnaissance only.
    #[default]
    Http,
    /// HTTP crawl with automatic headless browser rendering when SPA or thin-source signals justify it.
    Adaptive,
    /// Headless Chromium rendering for every eligible HTML page in the frontier.
    Rendered,
}

/// Callback receiving [`CrawlProgressEvent`]s while a crawl is in flight.
pub type CrawlObserver<'a> = &'a (dyn Fn(CrawlProgressEvent) + Send + Sync);

/// Persisted HTTP validators (`ETag`, `Last-Modified`) keyed by page URL.
pub type KnownValidators = std::collections::BTreeMap<String, HttpValidators>;

/// HTTP cache validators a server issued for one page, used for conditional revalidation.
///
/// Either field may be absent; a page with neither cannot be revalidated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpValidators {
    /// Opaque `ETag` response header value.
    pub etag: Option<String>,
    /// `Last-Modified` response header value.
    pub last_modified: Option<String>,
}

/// Prior page evidence keyed by page URL, used to rehydrate `304 Not Modified` responses.
pub type PriorPageCache = std::collections::BTreeMap<String, CachedPageEvidence>;

static NO_VALIDATORS: KnownValidators = KnownValidators::new();
static NO_PRIOR_CACHE: PriorPageCache = PriorPageCache::new();

fn ignore_progress(_event: CrawlProgressEvent) {}

/// Everything one crawl needs, with safe defaults for everything optional.
///
/// A request replaces a ladder of near-identical entry points that each added one more
/// positional argument. Start from [`CrawlRequest::new`] and add only what the caller has:
/// persisted validators and cache, a strategy, checkpoint persistence, or a progress observer.
pub struct CrawlRequest<'a> {
    seed: AuditTarget,
    crawl_budget: CrawlBudget,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
    strategy: CrawlStrategy,
    known_validators: &'a KnownValidators,
    prior_cache: &'a PriorPageCache,
    checkpoint: Option<(&'a crate::evidence_store::EvidenceStore, Option<&'a str>)>,
    observer: CrawlObserver<'a>,
}

impl<'a> CrawlRequest<'a> {
    /// Creates a request for a plain HTTP crawl with no cache, checkpoint or observer.
    #[must_use]
    pub fn new(
        seed: AuditTarget,
        crawl_budget: CrawlBudget,
        exec_budget: ExecutionBudget,
        policy: TargetPolicy,
    ) -> Self {
        Self {
            seed,
            crawl_budget,
            exec_budget,
            policy,
            strategy: CrawlStrategy::Http,
            known_validators: &NO_VALIDATORS,
            prior_cache: &NO_PRIOR_CACHE,
            checkpoint: None,
            observer: &ignore_progress,
        }
    }

    /// Reuses persisted validators and prior page evidence for conditional revalidation.
    #[must_use]
    pub fn with_cache(
        mut self,
        known_validators: &'a KnownValidators,
        prior_cache: &'a PriorPageCache,
    ) -> Self {
        self.known_validators = known_validators;
        self.prior_cache = prior_cache;
        self
    }

    /// Selects how page discovery acquires DOM links and routes.
    #[must_use]
    pub fn with_strategy(mut self, strategy: CrawlStrategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Persists crawl checkpoints in `store` so an interrupted scan can resume.
    #[must_use]
    pub fn with_checkpoint(
        mut self,
        store: &'a crate::evidence_store::EvidenceStore,
        run_id: Option<&'a str>,
    ) -> Self {
        self.checkpoint = Some((store, run_id));
        self
    }

    /// Reports acquisition progress to `observer` while the crawl runs.
    ///
    /// The observer is called from the scheduler as pages are admitted and completed, so work
    /// done inside it must be cheap: it runs between acquisitions, not concurrently with them.
    #[must_use]
    pub fn with_observer(mut self, observer: CrawlObserver<'a>) -> Self {
        self.observer = observer;
        self
    }
}

/// Performs a bounded, concurrent, same-origin crawl described by `request`.
///
/// Scheduling, deduplication and queue bounds live in the private crawl scheduler and in
/// [`frontier`]; this entry point exists so callers do not depend on the implementation.
pub async fn crawl(request: CrawlRequest<'_>) -> CrawlSummary {
    crawl::run_crawl(request).await
}

/// Version of the deterministic analysis rule set baked into [`CachedPageEvidence`].
///
/// Bumping this invalidates persisted `304 Not Modified` snapshots after rule changes.
pub const CACHE_RULES_VERSION: u32 = 1;

/// Default freshness window (in seconds) for cached browser runtime evidence.
pub const DEFAULT_BROWSER_FRESHNESS_SECS: u64 = 3600;

/// Computes a deterministic 64-bit fingerprint of the crawl/collector configuration
/// so changing strategy, target policy, or depth invalidates stale cached pages.
#[must_use]
pub fn compute_cache_fingerprint(
    policy: TargetPolicy,
    strategy: CrawlStrategy,
    max_depth: usize,
) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let bytes = format!(
        "rules={};policy={};strategy={};depth={}",
        CACHE_RULES_VERSION,
        match policy {
            TargetPolicy::PublicOnly => "public",
            TargetPolicy::AllowPrivate => "private",
        },
        match strategy {
            CrawlStrategy::Http => "http",
            CrawlStrategy::Adaptive => "adaptive",
            CrawlStrategy::Rendered => "rendered",
        },
        max_depth,
    );
    for b in bytes.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Returns `true` when `cached` holds browser runtime evidence captured within
/// `max_age_secs` of `now_unix_secs`.
#[must_use]
pub fn has_fresh_browser_evidence(
    cached: &CachedPageEvidence,
    max_age_secs: u64,
    now_unix_secs: u64,
) -> bool {
    cached
        .browser_captured_at_unix_secs
        .is_some_and(|ts| now_unix_secs.saturating_sub(ts) <= max_age_secs)
}

/// Persisted per-page crawl evidence used to rehydrate `304 Not Modified`
/// responses during incremental re-crawls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedPageEvidence {
    /// Analysis rule-set version that produced this cached report.
    #[serde(default)]
    pub rules_version: u32,
    /// Collector/crawl configuration fingerprint (`compute_cache_fingerprint`).
    #[serde(default)]
    pub config_fingerprint: u64,
    /// Unix timestamp when browser runtime evidence was last captured for this page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_captured_at_unix_secs: Option<u64>,
    /// Classified page type from the prior crawl.
    pub page_type: PageType,
    /// Outgoing same-origin links discovered on this page.
    pub links: Vec<AuditTarget>,
    /// Same-origin subresources referenced by this page.
    pub resources: Vec<resources::ResourceRef>,
    /// Cross-origin subresource references observed on this page.
    pub external_resources: usize,
    /// Application-graph input record for this page.
    pub graph_input: Option<crate::analysis::graph::GraphPageInput>,
    /// Full per-page deterministic audit report from the prior crawl.
    pub report: Option<crate::analysis::AuditReport>,
    /// Original HTTP status observed when the page was acquired.
    pub http_status: Option<u16>,
    /// External `<a href>` link targets discovered on this page.
    #[serde(default)]
    pub external_links: Vec<String>,
}

/// HTTP cache validators (`ETag` / `Last-Modified`) retained for a crawled page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageValidator {
    /// Normalised page URL.
    pub url: String,
    /// Observed `ETag` response header, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// Observed `Last-Modified` response header, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// Prior crawl evidence for this URL, used to rehydrate `304 Not Modified` responses.
    #[serde(default, skip_serializing)]
    pub cached_page: Option<CachedPageEvidence>,
}

/// Output of a bounded multi-page crawl and systemic clustering run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlSummary {
    /// Seed target URL.
    pub seed: AuditTarget,
    /// All discovered URLs with explicit coverage status.
    pub pages: Vec<DiscoveredPage>,
    /// Clustered issues appearing across 2 or more investigated pages.
    pub systemic_issues: Vec<SystemicIssue>,
    /// Whether the crawl terminated early due to [`CrawlBudget`].
    pub budget_exhausted: bool,
    /// Cross-page Application Graph findings grouped by dwarf.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub graph_results: Vec<AnalyserResult>,
    /// Explicit acquisition accounting for this crawl.
    #[serde(default)]
    pub coverage: CrawlCoverage,
    /// Distinct subresources acquired once per crawl, sorted by URL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<ResourceObservation>,
    /// Page-to-resource references observed during the crawl, sorted by page then resource.
    ///
    /// A reference is recorded even when the resource was never acquired or its acquisition
    /// failed, because the page still depends on it. Referencing pages are only known for pages
    /// whose document was fully captured.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_resources: Vec<PageResourceEdge>,
    /// Per-specialist totals accumulated before the page reports were released.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analysis_totals: Vec<DwarfAnalysisTotal>,
    /// Per-page deterministic diagnostics, sorted by URL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_diagnostics: Vec<PageDiagnostics>,
    /// Observed `ETag` / `Last-Modified` validators for conditional re-crawls.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_validators: Vec<PageValidator>,
}

/// Returns `true` when `resolved` stays within the same canonical origin as
/// `requested`, allowing `apex <-> www` host aliases and `http -> https`
/// upgrades on the same (or `apex <-> www`) host with default/matching ports.
#[must_use]
pub(crate) fn is_canonical_origin_alias(requested: &AuditTarget, resolved: &AuditTarget) -> bool {
    if Origin::from_target(requested) == Origin::from_target(resolved) {
        return true;
    }
    let (Ok(req), Ok(res)) = (
        Url::parse(requested.as_str()),
        Url::parse(resolved.as_str()),
    ) else {
        return false;
    };
    let scheme_ok =
        req.scheme() == res.scheme() || (req.scheme() == "http" && res.scheme() == "https");
    if !scheme_ok {
        return false;
    }
    if req.port_or_known_default() != res.port_or_known_default()
        && !(req.port().is_none() && res.port().is_none())
    {
        return false;
    }
    let (Some(asked_host), Some(final_host)) = (req.host_str(), res.host_str()) else {
        return false;
    };
    let asked = asked_host.to_ascii_lowercase();
    let landed = final_host.to_ascii_lowercase();
    asked == landed || landed == format!("www.{asked}") || asked == format!("www.{landed}")
}

/// Resolves the effective origin base for parsing sitemaps/robots after redirects:
/// promotes `final_url` when it is a canonical alias of `requested`.
pub(crate) fn effective_canonical_base(
    requested: &AuditTarget,
    final_url: &str,
    policy: TargetPolicy,
) -> AuditTarget {
    AuditTarget::parse(final_url, policy)
        .ok()
        .filter(|resolved| is_canonical_origin_alias(requested, resolved))
        .unwrap_or_else(|| requested.clone())
}

/// Extracts normalised, deduplicated, same-origin [`AuditTarget`] links from `obs`.
#[must_use]
pub fn discover_same_origin_links(
    base: &AuditTarget,
    obs: &DocumentObservations,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    if obs
        .meta_robots
        .as_deref()
        .is_some_and(|v| v.to_ascii_lowercase().contains("nofollow"))
    {
        return Vec::new();
    }
    let Ok(mut base_url) = Url::parse(base.as_str()) else {
        return Vec::new();
    };
    let base_origin = Origin::from_target(base);
    if let Some(ref base_href) = obs.base_href
        && let Ok(joined) = base_url.join(base_href)
        && let Ok(base_target) = AuditTarget::parse(joined.as_str(), policy)
        && Origin::from_target(&base_target) == base_origin
    {
        base_url = joined;
    }
    let mut seen = HashSet::new();
    seen.insert(base.as_str().to_owned());

    let mut out = Vec::new();
    for raw_href in obs
        .link_hrefs
        .iter()
        .chain(obs.hreflangs.iter().map(|h| &h.href))
    {
        let lower = raw_href.to_ascii_lowercase();
        if lower.starts_with('#')
            || lower.starts_with("mailto:")
            || lower.starts_with("tel:")
            || lower.starts_with("javascript:")
        {
            continue;
        }
        let Ok(mut resolved) = base_url.join(raw_href) else {
            continue;
        };
        resolved.set_fragment(None);
        strip_tracking_query_params(&mut resolved);
        let candidate = resolved.as_str().to_owned();
        let Ok(target) = AuditTarget::parse(&candidate, policy) else {
            continue;
        };
        if Origin::from_target(&target) != base_origin {
            continue;
        }
        if !seen.insert(target.as_str().to_owned()) {
            continue;
        }
        out.push(target);
    }
    out
}

fn strip_tracking_query_params(url: &mut Url) {
    let Some(query) = url.query() else {
        return;
    };
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            !lower.starts_with("utm_") && lower != "fbclid" && lower != "gclid"
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept.is_empty() {
        if !query.is_empty() {
            url.set_query(None);
        }
        return;
    }
    let mut pairs = url.query_pairs_mut();
    pairs.clear();
    for (k, v) in kept {
        pairs.append_pair(&k, &v);
    }
}

/// Language and optional regional market variant detected for a page.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LocaleVariant {
    /// Lowercased ISO-639-1 language subtag (for example `"en"` or `"de"`).
    pub language: String,
    /// Uppercased ISO-3166-1 region/market subtag when present (for example `"GB"` or `"US"`).
    pub market: Option<String>,
    /// Canonical BCP-47-style tag (for example `"en-GB"` or `"de"`).
    pub tag: String,
}

const KNOWN_LANG_CODES: &[&str] = &[
    "en", "de", "fr", "es", "it", "nl", "pl", "pt", "sv", "da", "no", "fi", "cs", "ja", "zh", "ko",
    "ru", "uk",
];

/// Parses a BCP-47-like tag (`"en-GB"`, `"de"`, `"fr_CA"`) into a [`LocaleVariant`].
#[must_use]
pub fn parse_locale_tag(raw: &str) -> Option<LocaleVariant> {
    let cleaned = raw.trim().replace('_', "-");
    let mut parts = cleaned.split('-');
    let lang = parts.next()?.to_ascii_lowercase();
    if lang.len() != 2 || !KNOWN_LANG_CODES.contains(&lang.as_str()) {
        return None;
    }
    let market = parts
        .next()
        .filter(|r| r.len() == 2 && r.chars().all(|c| c.is_ascii_alphabetic()))
        .map(str::to_ascii_uppercase);
    let tag = match &market {
        Some(m) => format!("{lang}-{m}"),
        None => lang.clone(),
    };
    Some(LocaleVariant {
        language: lang,
        market,
        tag,
    })
}

/// Detects a [`LocaleVariant`] from the first URL path segment (e.g. `/en-gb/pricing`).
#[must_use]
pub fn detect_locale_from_url(url: &AuditTarget) -> Option<LocaleVariant> {
    let parsed = Url::parse(url.as_str()).ok()?;
    let first = parsed.path().split('/').find(|seg| !seg.is_empty())?;
    parse_locale_tag(first)
}

/// Detects a [`LocaleVariant`] combining `<html lang>` and URL path signals.
#[must_use]
pub fn detect_locale(
    url: &AuditTarget,
    obs: Option<&DocumentObservations>,
) -> Option<LocaleVariant> {
    if let Some(html_lang) = obs.and_then(|o| o.html_lang.as_deref())
        && let Some(loc) = parse_locale_tag(html_lang)
    {
        return Some(loc);
    }
    detect_locale_from_url(url)
}

/// Computes a structural template fingerprint invariant to dynamic copy, prices, and IDs.
#[must_use]
pub fn template_fingerprint(obs: &DocumentObservations) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    };
    mix(&[u8::from(obs.landmarks.main_count > 0)]);
    mix(&[u8::from(!obs.form_controls.is_empty())]);
    for h in &obs.headings {
        mix(&[h.level]);
    }
    mix(&(obs.form_controls.len().min(8) as u64).to_le_bytes());
    mix(&((obs.link_hrefs.len() / 5).min(10) as u64).to_le_bytes());
    format!("tpl-{hash:016x}")
}

/// Extracts same-origin `Sitemap:` URLs from `robots.txt`.
#[must_use]
pub fn parse_robots_sitemaps(
    robots_txt: &str,
    base: &AuditTarget,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    let base_origin = Origin::from_target(base);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in robots_txt.lines() {
        let trimmed = line.trim();
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("sitemap") {
            continue;
        }
        if let Ok(target) = AuditTarget::parse(val.trim(), policy)
            && Origin::from_target(&target) == base_origin
            && seen.insert(target.as_str().to_owned())
        {
            out.push(target);
        }
    }
    out
}

/// Extracts and normalises same-origin URLs from an XML sitemap `<loc>` list.
#[must_use]
pub fn parse_sitemap_urls(xml: &str, base: &AuditTarget, policy: TargetPolicy) -> Vec<AuditTarget> {
    let ev = sitemap::SitemapEvidence::parse(xml, base, policy);
    if ev.kind != sitemap::SitemapKind::UrlSet {
        return Vec::new();
    }
    ev.urls
        .into_iter()
        .filter_map(|e| AuditTarget::parse(&e.loc, policy).ok())
        .collect()
}

/// Extracts same-origin child sitemap URLs from an XML `<sitemapindex>` document.
#[must_use]
pub fn parse_sitemap_index_urls(
    xml: &str,
    base: &AuditTarget,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    let ev = sitemap::SitemapEvidence::parse(xml, base, policy);
    if ev.kind != sitemap::SitemapKind::SitemapIndex {
        return Vec::new();
    }
    ev.child_sitemaps
        .into_iter()
        .filter_map(|e| AuditTarget::parse(&e.loc, policy).ok())
        .collect()
}

fn path_has_segment(path: &str, keyword: &str) -> bool {
    path.split('/').any(|seg| {
        let stem = seg.split('.').next().unwrap_or(seg);
        stem == keyword
            || stem.starts_with(&format!("{keyword}-"))
            || stem.starts_with(&format!("{keyword}_"))
    })
}

/// Orders discovered URLs so journey-critical pages are sampled ahead of legal/boilerplate pages.
#[must_use]
pub fn prioritise_representative_urls(mut urls: Vec<AuditTarget>) -> Vec<AuditTarget> {
    urls.sort_by_key(|u| {
        let p = Url::parse(u.as_str()).map_or_default(|parsed| parsed.path().to_ascii_lowercase());
        if p == "/" || p.is_empty() {
            0
        } else if path_has_segment(&p, "checkout")
            || path_has_segment(&p, "cart")
            || path_has_segment(&p, "product")
            || path_has_segment(&p, "pricing")
            || path_has_segment(&p, "login")
        {
            1
        } else if path_has_segment(&p, "privacy")
            || path_has_segment(&p, "terms")
            || path_has_segment(&p, "legal")
            || path_has_segment(&p, "imprint")
        {
            3
        } else {
            2
        }
    });
    urls
}

/// Classifies a page from its URL path and [`DocumentObservations`], including confidence and signals.
#[must_use]
pub fn classify_page_with_confidence(
    url: &AuditTarget,
    obs: &DocumentObservations,
) -> crate::analysis::site_rules::PageTypeClassification {
    let mut schema_types: Vec<String> =
        crate::analysis::schema::extract_entities(&obs.json_ld_blocks)
            .entities
            .into_iter()
            .flat_map(|e| e.entity_types)
            .collect();
    schema_types.sort();
    schema_types.dedup();
    let features = crate::analysis::site_rules::PageFeatures {
        url: url.as_str().to_owned(),
        requested_url: url.as_str().to_owned(),
        status_code: Some(200),
        depth: 0,
        bfs_click_depth: None,
        in_sitemap: false,
        indexable: true,
        title: obs.title.clone(),
        meta_description: obs.meta_description.clone(),
        canonical_url: obs.canonical_url.clone(),
        lang: obs.html_lang.clone(),
        word_count: Some(obs.visible_word_count),
        internal_link_count: obs.link_hrefs.len(),
        hreflang_count: obs.hreflangs.len(),
        text_simhash: None,
        schema_types,
        chrome_fingerprint: obs.chrome_fingerprint,
        classification: crate::analysis::site_rules::PageTypeClassification::default(),
    };
    crate::analysis::site_rules::classify_page_features(&features, !obs.form_controls.is_empty())
}

/// Classifies a page from its URL path and [`DocumentObservations`].
#[must_use]
pub fn classify_page(url: &AuditTarget, obs: &DocumentObservations) -> PageType {
    classify_page_with_confidence(url, obs).page_type
}

/// Clusters findings recurring across 2 or more pages into [`SystemicIssue`]s.
#[must_use]
pub fn cluster_systemic_issues(
    page_reports: &[(AuditTarget, PageType, AuditReport)],
) -> Vec<SystemicIssue> {
    type ClusterOccurrences<'a> = Vec<(&'a str, PageType, Severity, DwarfId, &'a str)>;
    let mut by_rule: BTreeMap<(String, Severity), ClusterOccurrences<'_>> = BTreeMap::new();
    for (target, page_type, report) in page_reports {
        let mut seen_rules_on_page = std::collections::BTreeSet::new();
        for analyser in &report.analysers {
            for finding in &analyser.findings {
                if seen_rules_on_page.insert((finding.rule_id.as_str(), finding.severity)) {
                    by_rule
                        .entry((finding.rule_id.to_string(), finding.severity))
                        .or_default()
                        .push((
                            target.as_str(),
                            *page_type,
                            finding.severity,
                            analyser.dwarf_id,
                            finding.title.as_str(),
                        ));
                }
            }
        }
    }

    let mut clusters = Vec::new();
    for ((rule_id, _), occurrences) in by_rule {
        if occurrences.len() < 2 {
            continue;
        }
        let first_title = occurrences.first().map_or(rule_id.as_str(), |o| o.4);
        let affected_urls: Vec<String> = occurrences
            .iter()
            .map(|(url, _, _, _, _)| (*url).to_owned())
            .collect();
        let mut affected_page_types: Vec<PageType> =
            occurrences.iter().map(|(_, pt, _, _, _)| *pt).collect();
        // The cluster is attributed to the highest severity it contains, and to the specialist
        // responsible for the most occurrences (ties resolved by identifier order) so the
        // attribution does not depend on completion order.
        let severity = occurrences
            .iter()
            .map(|(_, _, severity, _, _)| *severity)
            .max()
            .unwrap_or(Severity::Info);
        let mut dwarf_counts: BTreeMap<DwarfId, usize> = BTreeMap::new();
        for (_, _, _, dwarf, _) in &occurrences {
            *dwarf_counts.entry(*dwarf).or_insert(0) += 1;
        }
        let dwarf_id = dwarf_counts
            .iter()
            .max_by_key(|(dwarf, count)| (**count, std::cmp::Reverse(**dwarf)))
            .map_or(DwarfId::Kommandant, |(dwarf, _)| *dwarf);
        affected_page_types.sort();
        affected_page_types.dedup();

        let count = affected_urls.len();
        let is_config_rule = rule_id.starts_with("sec.") || rule_id.starts_with("netz.");
        let classification = if is_config_rule {
            SystemicClassification::SuspectedCommonConfiguration
        } else if affected_page_types.len() >= 2 {
            SystemicClassification::SuspectedSharedTemplate
        } else {
            SystemicClassification::RepeatedRuleOccurrence
        };
        clusters.push(SystemicIssue {
            id: format!("SYS-{}", clusters.len() + 1),
            rule_id: RuleId::new(rule_id.clone()),
            affected_urls,
            affected_page_types,
            classification,
            summary: format!(
                "{first_title} — recurred across {count} distinct pages ({classification:?})."
            ),
            recurrence_confidence: if count >= 3 {
                Confidence::High
            } else {
                Confidence::Medium
            },
            // Recurrence across pages does not prove a single internal root cause.
            shared_cause_confidence: if is_config_rule {
                Confidence::Medium
            } else {
                Confidence::Low
            },
            severity,
            dwarf_id,
        });
    }
    clusters
}

/// Attributes failed shared subresources (`ResourceStatus::Failed`) referenced by
/// 2 or more discovered pages to a single [`SystemicIssue`] with exact affected
/// page scope.
#[must_use]
pub fn cluster_failed_resource_dependencies(
    resources: &[ResourceObservation],
    page_resources: &[PageResourceEdge],
    pages: &[DiscoveredPage],
) -> Vec<SystemicIssue> {
    let page_types: BTreeMap<&str, PageType> = pages
        .iter()
        .map(|p| (p.url.as_str(), p.page_type))
        .collect();

    let mut clusters = Vec::new();
    for res in resources {
        let is_failed =
            res.status == ResourceStatus::Failed || res.http_status.is_some_and(|s| s >= 400);
        if !is_failed {
            continue;
        }
        let mut affected_urls: Vec<String> = page_resources
            .iter()
            .filter(|edge| edge.resource_url == res.url)
            .map(|edge| edge.page_url.clone())
            .collect();
        affected_urls.sort();
        affected_urls.dedup();
        if affected_urls.len() < 2 {
            continue;
        }

        let mut affected_page_types: Vec<PageType> = affected_urls
            .iter()
            .filter_map(|u| page_types.get(u.as_str()).copied())
            .collect();
        affected_page_types.sort();
        affected_page_types.dedup();

        let status_detail = res
            .http_status
            .map(|s| format!("HTTP {s}"))
            .or_else(|| res.error.clone())
            .unwrap_or_else(|| "request failed".to_owned());

        let severity = if matches!(res.kind, ResourceKind::Script | ResourceKind::Stylesheet) {
            Severity::High
        } else {
            Severity::Medium
        };

        clusters.push(SystemicIssue {
            id: format!("DEP-{}", clusters.len() + 1),
            rule_id: RuleId::new("netz.dependency.shared_resource_failure"),
            affected_urls: affected_urls.clone(),
            affected_page_types,
            classification: SystemicClassification::SuspectedSharedTemplate,
            summary: format!(
                "Shared {:?} dependency `{}` failed ({status_detail}) across {} pages.",
                res.kind,
                res.url,
                affected_urls.len()
            ),
            recurrence_confidence: Confidence::High,
            shared_cause_confidence: Confidence::High,
            severity,
            dwarf_id: DwarfId::Netz,
        });
    }
    clusters
}

/// Aggregates per-specialist work from page reports that the caller is about to release.
///
/// The crawl analyses every page and then discards its report, which previously left the
/// workbench unable to credit any dwarf with the work it had done. The totals are ordinary sums
/// over observed checks and findings, not estimates.
#[must_use]
pub fn aggregate_analysis_totals(
    page_reports: &[(AuditTarget, PageType, AuditReport)],
) -> Vec<DwarfAnalysisTotal> {
    aggregate_analysis_totals_with_graph(page_reports, &[])
}

/// Aggregates per-dwarf check and finding totals across crawled pages and site-level graph analysers.
#[must_use]
pub fn aggregate_analysis_totals_with_graph(
    page_reports: &[(AuditTarget, PageType, AuditReport)],
    graph_results: &[crate::domain::AnalyserResult],
) -> Vec<DwarfAnalysisTotal> {
    let mut totals: BTreeMap<DwarfId, DwarfAnalysisTotal> = BTreeMap::new();
    let mut accumulate = |analyser: &crate::domain::AnalyserResult| {
        let entry = totals
            .entry(analyser.dwarf_id)
            .or_insert(DwarfAnalysisTotal {
                dwarf_id: analyser.dwarf_id,
                checks_evaluated: 0,
                checks_passed: 0,
                checks_failed: 0,
                checks_skipped: 0,
                checks_unavailable: 0,
                findings_count: 0,
            });
        entry.checks_evaluated += analyser.checks.len();
        entry.findings_count += analyser.findings.len();
        for check in &analyser.checks {
            match check {
                CheckStatus::Passed { .. } => entry.checks_passed += 1,
                CheckStatus::Failed { .. } => entry.checks_failed += 1,
                CheckStatus::Skipped { .. } => entry.checks_skipped += 1,
                CheckStatus::Unavailable { .. } => entry.checks_unavailable += 1,
            }
        }
    };
    for (_, _, report) in page_reports {
        for analyser in &report.analysers {
            accumulate(analyser);
        }
    }
    for analyser in graph_results {
        accumulate(analyser);
    }
    totals.into_values().collect()
}

/// Performs a bounded, concurrent, same-origin crawl starting from `seed`.
///
/// Shorthand for [`crawl`] with a default [`CrawlRequest`].
pub async fn crawl_and_cluster(
    seed: AuditTarget,
    crawl_budget: CrawlBudget,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
) -> CrawlSummary {
    crawl(CrawlRequest::new(seed, crawl_budget, exec_budget, policy)).await
}

/// Extracts deduplicated external `http(s)` `<a href>` targets discovered on `base`.
#[must_use]
pub fn discover_external_links(base: &AuditTarget, obs: &DocumentObservations) -> Vec<String> {
    let Ok(base_url) = Url::parse(base.as_str()) else {
        return Vec::new();
    };
    let base_host = base_url.host_str().unwrap_or_default().to_ascii_lowercase();
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for link in &obs.links {
        let trimmed = link.href.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.to_ascii_lowercase().starts_with("javascript:")
            || trimmed.to_ascii_lowercase().starts_with("mailto:")
            || trimmed.to_ascii_lowercase().starts_with("tel:")
        {
            continue;
        }
        let Ok(mut resolved) = base_url.join(trimmed) else {
            continue;
        };
        if !matches!(resolved.scheme(), "http" | "https") {
            continue;
        }
        resolved.set_fragment(None);
        let host = resolved.host_str().unwrap_or_default().to_ascii_lowercase();
        if host.is_empty() || host == base_host {
            continue;
        }
        let url_str = String::from(resolved);
        if seen.insert(url_str.clone()) {
            out.push(url_str);
        }
    }
    out
}

pub(crate) fn build_captured_graph_input(
    target: &AuditTarget,
    data: &crate::domain::HttpEvidence,
    obs: &DocumentObservations,
    depth: usize,
    in_sitemap: bool,
    policy: TargetPolicy,
) -> GraphPageInput {
    let effective_target =
        AuditTarget::parse(&data.final_url, policy).unwrap_or_else(|_| target.clone());
    let internal_links = discover_same_origin_links(&effective_target, obs, policy)
        .into_iter()
        .map(|t| t.as_str().to_owned())
        .collect();
    let same_page_fragments = obs
        .link_hrefs
        .iter()
        .filter_map(|h| h.strip_prefix('#').map(str::to_owned))
        .collect();
    let meta_noindex = obs
        .meta_robots
        .as_deref()
        .is_some_and(|v| v.to_ascii_lowercase().contains("noindex"));
    let header_noindex = header_value(data, "x-robots-tag")
        .is_some_and(|v| v.to_ascii_lowercase().contains("noindex"));
    GraphPageInput {
        url: data.final_url.clone(),
        requested_url: target.as_str().to_owned(),
        status_code: Some(data.status_code),
        redirect_targets: data
            .redirect_chain
            .iter()
            .map(|h| h.from_url.clone())
            .collect(),
        depth,
        in_sitemap,
        indexable: data.status_code == 200 && !meta_noindex && !header_noindex,
        canonical_url: obs.canonical_url.clone(),
        title: obs.title.clone(),
        meta_description: obs.meta_description.clone(),
        internal_links,
        hreflangs: obs.hreflangs.clone(),
        same_page_fragments,
        all_ids: obs.all_ids.clone(),
        lang: obs.html_lang.clone(),
        entities: crate::analysis::schema::extract_entities(&obs.json_ld_blocks).entities,
        resources: Vec::new(),
        text_simhash: crate::analysis::graph::compute_text_simhash(&obs.main_content_text),
        word_count: Some(obs.visible_word_count),
        chrome_fingerprint: obs.chrome_fingerprint,
    }
}

pub(crate) fn unreachable_graph_input(
    target: &AuditTarget,
    depth: usize,
    in_sitemap: bool,
) -> GraphPageInput {
    GraphPageInput {
        url: target.as_str().to_owned(),
        requested_url: target.as_str().to_owned(),
        status_code: None,
        redirect_targets: Vec::new(),
        depth,
        in_sitemap,
        indexable: false,
        canonical_url: None,
        title: None,
        meta_description: None,
        internal_links: Vec::new(),
        hreflangs: Vec::new(),
        same_page_fragments: Vec::new(),
        all_ids: HashSet::new(),
        lang: None,
        entities: Vec::new(),
        resources: Vec::new(),
        text_simhash: None,
        word_count: None,
        chrome_fingerprint: None,
    }
}

/// Fetches `/sitemap.xml` (including bounded `<sitemapindex>` child sitemaps)
/// on `seed`'s origin and returns prioritised same-origin URLs.
/// Maximum child sitemaps fetched across nested `<sitemapindex>` trees.
const MAX_CHILD_SITEMAPS: usize = 25;
/// Maximum `<sitemapindex>` nesting depth.
const MAX_SITEMAP_INDEX_DEPTH: usize = 3;

/// Fetches `/sitemap.xml` (plus any `Sitemap:` directives already observed in `robots.txt`),
/// decoding XML entities, `.xml.gz` payloads, and nested `<sitemapindex>` trees.
pub async fn seed_sitemap_urls(
    seed: &AuditTarget,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    seed_sitemap_urls_with_robots(seed, &[], exec_budget, policy).await
}

/// Variant of [`seed_sitemap_urls`] that reuses `Sitemap:` directives already parsed from
/// `robots.txt` without fetching `/robots.txt` a second time.
pub async fn seed_sitemap_urls_with_robots(
    seed: &AuditTarget,
    robots_sitemaps: &[AuditTarget],
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    seed_sitemap_urls_and_evidence_with_robots(seed, robots_sitemaps, exec_budget, policy)
        .await
        .0
}

/// Like [`seed_sitemap_urls_with_robots`] but also returns the structured
/// [`sitemap::SitemapEvidence`] of every sitemap that was actually fetched and parsed, so
/// site-wide rules can judge sitemap hygiene from observed data.
pub async fn seed_sitemap_urls_and_evidence_with_robots(
    seed: &AuditTarget,
    robots_sitemaps: &[AuditTarget],
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
) -> (Vec<AuditTarget>, Vec<sitemap::SitemapEvidence>) {
    let Ok(seed_url) = Url::parse(seed.as_str()) else {
        return (Vec::new(), Vec::new());
    };
    let sm_budget = ExecutionBudget {
        audit_timeout: exec_budget.audit_timeout.min(Duration::from_secs(5)),
        http_timeout: exec_budget.http_timeout.min(Duration::from_secs(5)),
        ..exec_budget
    };

    let mut roots = Vec::new();
    let mut seen_roots = HashSet::new();
    if let Ok(sm_url) = seed_url.join("/sitemap.xml")
        && let Ok(sm_target) = AuditTarget::parse(sm_url.as_str(), policy)
        && Origin::from_target(&sm_target) == Origin::from_target(seed)
        && seen_roots.insert(sm_target.as_str().to_owned())
    {
        roots.push(sm_target);
    }
    for sm in robots_sitemaps {
        if is_canonical_origin_alias(seed, sm) && seen_roots.insert(sm.as_str().to_owned()) {
            roots.push(sm.clone());
        }
    }
    if roots.is_empty() {
        return (Vec::new(), Vec::new());
    }

    collect_child_sitemaps(roots, seed, &sm_budget, policy).await
}

async fn collect_child_sitemaps(
    initial_sitemaps: Vec<AuditTarget>,
    seed: &AuditTarget,
    sm_budget: &ExecutionBudget,
    policy: TargetPolicy,
) -> (Vec<AuditTarget>, Vec<sitemap::SitemapEvidence>) {
    let mut all_urls = Vec::new();
    let mut evidences = Vec::new();
    let mut visited_urls = HashSet::new();
    let mut visited_sitemaps = HashSet::new();
    let mut queue: std::collections::VecDeque<(AuditTarget, usize)> = initial_sitemaps
        .into_iter()
        .filter(|sm| visited_sitemaps.insert(sm.as_str().to_owned()))
        .map(|sm| (sm, 0))
        .collect();
    let mut fetched_count = 0usize;

    while let Some((sitemap_target, depth)) = queue.pop_front() {
        if fetched_count >= MAX_CHILD_SITEMAPS {
            break;
        }
        fetched_count += 1;
        let snap = collection::collect_http(&sitemap_target, sm_budget, policy).await;
        let data = match snap.http {
            CollectorOutcome::Captured { data } => data,
            CollectorOutcome::Partial { data, warnings } => {
                tracing::warn!(
                    sitemap = sitemap_target.as_str(),
                    warnings = ?warnings,
                    "sitemap truncated at response byte cap; parsing observed entries"
                );
                data
            }
            CollectorOutcome::Failed { .. } | CollectorOutcome::Skipped { .. } => continue,
        };
        if !(200..=299).contains(&data.status_code) {
            continue;
        }
        let effective_base = effective_canonical_base(seed, &data.final_url, policy);
        evidences.push(sitemap::SitemapEvidence::parse(
            &data.body_text,
            &effective_base,
            policy,
        ));
        let child_indices = parse_sitemap_index_urls(&data.body_text, &effective_base, policy);
        if !child_indices.is_empty() && depth < MAX_SITEMAP_INDEX_DEPTH {
            for child in child_indices {
                if visited_sitemaps.insert(child.as_str().to_owned()) {
                    queue.push_back((child, depth + 1));
                }
            }
        }
        for u in parse_sitemap_urls(&data.body_text, &effective_base, policy) {
            if visited_urls.insert(u.as_str().to_owned()) {
                all_urls.push(u);
            }
        }
    }
    (prioritise_representative_urls(all_urls), evidences)
}

/// Remediation scope for a grouped finding cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixScope {
    /// Origin-wide or cross-page graph/server finding (`site.*`, `graph.*`).
    SiteWide,
    /// Shared template or component defect recurring across 2+ pages.
    SharedComponent,
    /// Isolated defect observed on a single page.
    PerPage,
}

/// Fix-oriented remediation group aggregating findings by component signature or site-wide scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixGroup {
    /// Deterministic group identifier (`"FIX-1"`, `"FIX-2"`, ...).
    pub group_id: String,
    /// Scope classification (`site_wide`, `shared_component`, or `per_page`).
    pub scope: FixScope,
    /// Normalised component or evidence signature used for grouping.
    pub component_signature: String,
    /// Underlying deterministic rule identifier.
    pub rule_id: RuleId,
    /// Responsible specialist in **Die Zwergenbrigade**.
    pub dwarf_id: DwarfId,
    /// Highest impact severity observed across grouped occurrences.
    pub severity: Severity,
    /// Representative finding title.
    pub title: String,
    /// Sorted list of affected page URLs (empty for pure site-wide graph items without page refs).
    pub affected_urls: Vec<String>,
    /// Optional remediation guidance.
    pub remediation: Option<String>,
}

fn is_site_wide_or_transport_rule(rule_id: &str) -> bool {
    rule_id.starts_with("site.")
        || rule_id.starts_with("graph.")
        || rule_id.starts_with("sec.headers.")
        || rule_id.starts_with("sec.transport.")
        || rule_id.starts_with("sec.tls.")
        || rule_id.starts_with("netz.http.")
}

fn component_signature_for_finding(
    rule_id: &str,
    evidence_refs: &[EvidenceRef],
    title: &str,
) -> String {
    if is_site_wide_or_transport_rule(rule_id) {
        return format!("{rule_id}::site-wide");
    }
    if let Some(first) = evidence_refs.first() {
        let trimmed = first.detail.trim();
        let is_page_url = trimmed.starts_with("http://") || trimmed.starts_with("https://");
        let is_count_only = trimmed.contains('=') && !trimmed.contains('/');
        if !trimmed.is_empty() && !is_page_url && !is_count_only {
            return format!("{rule_id}::{trimmed}");
        }
    }
    format!("{rule_id}::{title}")
}

/// Groups page-level and graph/site-wide findings in `summary` into fix-oriented
/// [`FixGroup`] items keyed by component signature and ordered by severity and impact.
#[must_use]
pub fn group_fixes_by_component(summary: &CrawlSummary) -> Vec<FixGroup> {
    type GroupKey = (bool, String, String);
    struct Accumulator {
        rule_id: RuleId,
        dwarf_id: DwarfId,
        severity: Severity,
        title: String,
        remediation: Option<String>,
        urls: Vec<String>,
    }

    let mut groups: BTreeMap<GroupKey, Accumulator> = BTreeMap::new();

    for page in &summary.page_diagnostics {
        for f in &page.findings {
            let sig =
                component_signature_for_finding(f.rule_id.as_str(), &f.evidence_refs, &f.title);
            let is_site_header_or_graph = is_site_wide_or_transport_rule(f.rule_id.as_str());
            let key = (is_site_header_or_graph, f.rule_id.to_string(), sig);
            let entry = groups.entry(key).or_insert_with(|| Accumulator {
                rule_id: f.rule_id.clone(),
                dwarf_id: f.dwarf_id,
                severity: f.severity,
                title: f.title.clone(),
                remediation: f.remediation.clone(),
                urls: Vec::new(),
            });
            if f.severity > entry.severity {
                entry.severity = f.severity;
            }
            if !entry.urls.contains(&page.url) {
                entry.urls.push(page.url.clone());
            }
        }
    }

    for analyser in &summary.graph_results {
        for f in &analyser.findings {
            let sig =
                component_signature_for_finding(f.rule_id.as_str(), &f.evidence_refs, &f.title);
            let key = (true, f.rule_id.to_string(), sig);
            let entry = groups.entry(key).or_insert_with(|| Accumulator {
                rule_id: f.rule_id.clone(),
                dwarf_id: analyser.dwarf_id,
                severity: f.severity,
                title: f.title.clone(),
                remediation: f.remediation.clone(),
                urls: Vec::new(),
            });
            if f.severity > entry.severity {
                entry.severity = f.severity;
            }
        }
    }

    let mut out: Vec<FixGroup> = groups
        .into_iter()
        .map(|((is_site, _, sig), mut acc)| {
            acc.urls.sort();
            let scope = if is_site {
                FixScope::SiteWide
            } else if acc.urls.len() >= 2 {
                FixScope::SharedComponent
            } else {
                FixScope::PerPage
            };
            FixGroup {
                group_id: String::new(),
                scope,
                component_signature: sig,
                rule_id: acc.rule_id,
                dwarf_id: acc.dwarf_id,
                severity: acc.severity,
                title: acc.title,
                affected_urls: acc.urls,
                remediation: acc.remediation,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.affected_urls.len().cmp(&a.affected_urls.len()))
            .then_with(|| a.rule_id.as_str().cmp(b.rule_id.as_str()))
            .then_with(|| a.component_signature.cmp(&b.component_signature))
    });
    for (idx, group) in out.iter_mut().enumerate() {
        group.group_id = format!("FIX-{}", idx + 1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let login =
            AuditTarget::parse("https://example.org/login", TargetPolicy::PublicOnly).unwrap();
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
        let seed =
            AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).expect("seed");
        let shared_ref = vec![EvidenceRef::new(
            crate::domain::EvidenceSource::HttpBody,
            "missing_alt=/img/shared-banner.png",
        )];
        let make_pf =
            |rule: &str, title: &str, sev: Severity, refs: Vec<EvidenceRef>| PageFinding {
                rule_id: RuleId::new(rule.to_owned()),
                dwarf_id: DwarfId::Zugaenglichkeits,
                severity: sev,
                confidence: Confidence::High,
                title: title.to_owned(),
                summary: "s".to_owned(),
                remediation: None,
                evidence_refs: refs,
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
        let www =
            AuditTarget::parse("https://www.example.org/home", TargetPolicy::PublicOnly).unwrap();
        let http_apex =
            AuditTarget::parse("http://example.org/", TargetPolicy::PublicOnly).unwrap();
        let sub =
            AuditTarget::parse("https://blog.example.org/", TargetPolicy::PublicOnly).unwrap();
        let foreign =
            AuditTarget::parse("https://other.example/", TargetPolicy::PublicOnly).unwrap();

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
}
