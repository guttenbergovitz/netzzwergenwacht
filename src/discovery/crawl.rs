//! Concurrent, bounded application crawl.
//!
//! Acquisition is scheduled rather than looped: a bounded number of worker tasks consume from a
//! deduplicating frontier, and every task obeys the caller's [`ExecutionBudget`] and
//! [`TargetPolicy`]. The scheduling contract is recorded in ADR 0027.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use tokio::task::JoinSet;
use url::Url;

use super::frontier::{CrawlFrontier, DiscoverySource, EnqueueOutcome};
use super::resources::{self, ResourceCoverage, ResourceObservation, ResourceRef, ResourceStatus};
use super::robots;
use super::{
    CrawlBudget, CrawlCoverage, CrawlSummary, DiscoveredPage, PageCrawlStatus, PageType,
    aggregate_analysis_totals_with_graph, build_captured_graph_input, classify_page,
    cluster_systemic_issues, discover_same_origin_links, prioritise_representative_urls,
    unreachable_graph_input,
};
use crate::analysis::AuditReport;
use crate::analysis::document::DocumentObservations;
use crate::analysis::graph::{ApplicationGraph, GraphPageInput};
use crate::collection;
use crate::domain::{AuditTarget, CollectorOutcome, ExecutionBudget, TargetPolicy};

/// Upper bound on concurrent acquisitions against one host.
///
/// The global limit still applies. This bound exists so that a single-origin audit stays polite
/// even when the global budget allows more workers.
const MAX_PER_ORIGIN: usize = 4;

/// Everything one acquisition contributes to the crawl result.
struct PageOutcome {
    target: AuditTarget,
    final_target: Option<AuditTarget>,
    depth: usize,
    status: PageCrawlStatus,
    page_type: PageType,
    links: Vec<AuditTarget>,
    graph_input: Option<GraphPageInput>,
    report: Option<AuditReport>,
    /// HTTP status observed for the page, absent when no response was received.
    http_status: Option<u16>,
    /// Same-origin subresources referenced by the captured document.
    resources: Vec<ResourceRef>,
    /// Cross-origin subresource references observed but not acquired.
    external_resources: usize,
    /// Unique external `http(s)` `<a href>` links discovered on this page.
    external_links: Vec<String>,
    /// Unix timestamp when browser runtime evidence was captured for this page.
    browser_captured_at_unix_secs: Option<u64>,
    /// HTTP cache validator (`ETag` / `Last-Modified`) observed for this page.
    validator: Option<super::PageValidator>,
}

/// Crawl-wide acquisition settings shared by every page task.
#[derive(Clone, Copy)]
struct PageSchedule {
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
    max_depth: usize,
    strategy: super::CrawlStrategy,
}

fn origin_key(target: &AuditTarget) -> String {
    Url::parse(target.as_str())
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default()
}

fn has_capacity(
    entry: &super::frontier::FrontierEntry,
    in_flight: &HashMap<String, usize>,
    per_origin: usize,
) -> bool {
    in_flight
        .get(&origin_key(&entry.target))
        .copied()
        .unwrap_or(0)
        < per_origin
}

/// Pops the next entry whose origin has spare capacity, holding back the rest.
fn take_spawnable(
    frontier: &mut CrawlFrontier,
    pending: &mut Vec<super::frontier::FrontierEntry>,
    in_flight: &HashMap<String, usize>,
    per_origin: usize,
) -> Option<super::frontier::FrontierEntry> {
    let frontier_min_depth = frontier.peek_min_depth();
    if let Some((position, _)) = pending
        .iter()
        .enumerate()
        .filter(|(_, entry)| has_capacity(entry, in_flight, per_origin))
        .min_by_key(|(_, entry)| entry.depth)
        && frontier_min_depth.is_none_or(|d| pending[position].depth <= d)
    {
        return Some(pending.remove(position));
    }
    let mut blocked = Vec::new();
    let mut picked = None;
    while let Some(entry) = frontier.pop() {
        if has_capacity(&entry, in_flight, per_origin) {
            picked = Some(entry);
            break;
        }
        blocked.push(entry);
    }
    pending.extend(blocked);
    picked
}

type PriorValidatorCache = (super::HttpValidators, super::CachedPageEvidence);

fn rehydrate_page_outcome(
    target: AuditTarget,
    depth: usize,
    etag: Option<String>,
    last_modified: Option<String>,
    cached: super::CachedPageEvidence,
) -> PageOutcome {
    let url = target.as_str().to_owned();
    PageOutcome {
        final_target: Some(target.clone()),
        target,
        depth,
        status: PageCrawlStatus::ReusedEvidence,
        page_type: cached.page_type,
        links: cached.links,
        graph_input: cached.graph_input,
        report: cached.report,
        http_status: cached.http_status.or(Some(304)),
        resources: cached.resources,
        external_resources: cached.external_resources,
        external_links: cached.external_links,
        browser_captured_at_unix_secs: cached.browser_captured_at_unix_secs,
        validator: Some(super::PageValidator {
            url,
            etag,
            last_modified,
            cached_page: None,
        }),
    }
}

/// Acquires one page and prepares everything derived from it.
async fn acquire_page(
    target: AuditTarget,
    depth: usize,
    remaining: std::time::Duration,
    schedule: PageSchedule,
    in_sitemap: bool,
    cache: Arc<collection::CrawlHttpCache>,
    prior: Option<PriorValidatorCache>,
) -> PageOutcome {
    let exec_budget = schedule.exec_budget;
    let policy = schedule.policy;
    let max_depth = schedule.max_depth;
    let per_page_budget = ExecutionBudget {
        audit_timeout: exec_budget.audit_timeout.min(remaining),
        http_timeout: exec_budget.http_timeout.min(remaining),
        ..exec_budget
    };
    let expected_fp = super::compute_cache_fingerprint(policy, schedule.strategy, max_depth);
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if depth > 0
        && let Some((
            super::HttpValidators {
                etag,
                last_modified,
            },
            cached,
        )) = prior
        && (etag.is_some() || last_modified.is_some())
        && cached.rules_version == super::CACHE_RULES_VERSION
        && cached.config_fingerprint == expected_fp
        && ((schedule.strategy != super::CrawlStrategy::Rendered
            && !(schedule.strategy == super::CrawlStrategy::Adaptive
                && cached.browser_captured_at_unix_secs.is_some()))
            || super::has_fresh_browser_evidence(
                &cached,
                super::DEFAULT_BROWSER_FRESHNESS_SECS,
                now_unix_secs,
            ))
        && matches!(
            collection::check_if_unchanged(
                &target,
                etag.as_deref(),
                last_modified.as_deref(),
                &per_page_budget,
                policy,
            )
            .await,
            collection::ConditionalCheckOutcome::Unchanged
        )
    {
        return rehydrate_page_outcome(target, depth, etag, last_modified, cached);
    }
    let mut snapshot =
        collection::collect_http_cached(&target, &per_page_budget, policy, &cache).await;
    let should_render = match &snapshot.http {
        CollectorOutcome::Captured { data } => {
            let obs = DocumentObservations::from_html(&data.body_text);
            should_render_page(schedule.strategy, &obs, &data.body_text)
        }
        _ => false,
    };
    if should_render && remaining > std::time::Duration::from_secs(5) {
        let render_target = match &snapshot.http {
            CollectorOutcome::Captured { data } => {
                AuditTarget::parse(&data.final_url, policy).unwrap_or_else(|_| target.clone())
            }
            _ => target.clone(),
        };
        snapshot.browser = crate::adapters::browser::run_browser_with_policy(
            &render_target,
            remaining.min(std::time::Duration::from_secs(20)),
            policy,
        )
        .await;
    }
    let mut outcome =
        outcome_from_snapshot(target, depth, max_depth, in_sitemap, policy, &snapshot);
    if let CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } =
        &snapshot.browser
    {
        outcome.browser_captured_at_unix_secs = Some(now_unix_secs);
        let base = outcome.final_target.as_ref().unwrap_or(&outcome.target);
        let mut seen_links: HashSet<String> = outcome
            .links
            .iter()
            .map(|l| l.as_str().to_owned())
            .collect();
        for link in extract_rendered_same_origin_links(base, data, policy) {
            if seen_links.insert(link.as_str().to_owned()) {
                outcome.links.push(link);
            }
        }
        let mut seen_res: HashSet<String> = outcome
            .resources
            .iter()
            .map(|r| r.url.as_str().to_owned())
            .collect();
        for res in extract_rendered_resources(base, data, policy) {
            if seen_res.insert(res.url.as_str().to_owned()) {
                outcome.resources.push(res);
            }
        }
    }
    outcome
}

fn should_render_page(
    strategy: super::CrawlStrategy,
    obs: &DocumentObservations,
    body_text: &str,
) -> bool {
    match strategy {
        super::CrawlStrategy::Http => false,
        super::CrawlStrategy::Rendered => true,
        super::CrawlStrategy::Adaptive => {
            let lower = body_text.to_ascii_lowercase();
            let spa_marker = lower.contains("id=\"root\"")
                || lower.contains("id=\"app\"")
                || lower.contains("id=\"__next\"")
                || lower.contains("data-reactroot")
                || lower.contains("<script type=\"module\"");
            spa_marker || (obs.content.paragraphs.is_empty() && !obs.scripts.is_empty())
        }
    }
}

fn extract_rendered_same_origin_links(
    base: &AuditTarget,
    browser: &crate::domain::BrowserEvidence,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    let Some(inventory) = &browser.interactive_inventory else {
        return Vec::new();
    };
    let base_origin = super::Origin::from_target(base);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for el in &inventory.elements {
        let Some(link) = &el.target_link else {
            continue;
        };
        if !link.same_origin || link.fragment_only {
            continue;
        }
        let Some(origin) = &link.href_origin else {
            continue;
        };
        let path = link.href_path.as_deref().unwrap_or("/");
        let candidate = format!("{origin}{path}");
        let Ok(parsed) = AuditTarget::parse(&candidate, policy) else {
            continue;
        };
        if super::Origin::from_target(&parsed) != base_origin {
            continue;
        }
        if seen.insert(parsed.as_str().to_owned()) {
            out.push(parsed);
        }
    }
    out
}

fn extract_rendered_resources(
    base: &AuditTarget,
    browser: &crate::domain::BrowserEvidence,
    policy: TargetPolicy,
) -> Vec<ResourceRef> {
    let base_origin = super::Origin::from_target(base);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for res in &browser.resources {
        let kind = match res.resource_type.to_ascii_lowercase().as_str() {
            "script" => super::ResourceKind::Script,
            "stylesheet" => super::ResourceKind::Stylesheet,
            "image" | "img" => super::ResourceKind::Image,
            "font" => super::ResourceKind::Font,
            _ => continue,
        };
        let Ok(mut parsed) = Url::parse(&res.url) else {
            continue;
        };
        parsed.set_fragment(None);
        let Ok(target) = AuditTarget::parse(parsed.as_str(), policy) else {
            continue;
        };
        if super::Origin::from_target(&target) != base_origin {
            continue;
        }
        if seen.insert(target.as_str().to_owned()) {
            out.push(ResourceRef { url: target, kind });
        }
    }
    out
}

fn outcome_from_snapshot(
    target: AuditTarget,
    depth: usize,
    max_depth: usize,
    in_sitemap: bool,
    policy: TargetPolicy,
    snapshot: &crate::domain::EvidenceSnapshot,
) -> PageOutcome {
    let http_status = match &snapshot.http {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
            Some(data.status_code)
        }
        CollectorOutcome::Failed { .. } | CollectorOutcome::Skipped { .. } => None,
    };

    let (
        status,
        final_target,
        page_type,
        links,
        graph_input,
        report,
        resources,
        external_resources,
        external_links,
    ) = match &snapshot.http {
        CollectorOutcome::Captured { data } => {
            let effective_target =
                AuditTarget::parse(&data.final_url, policy).unwrap_or_else(|_| target.clone());
            let same_origin_as_requested = super::Origin::from_target(&effective_target)
                == super::Origin::from_target(&target)
                || (depth == 0 && super::is_canonical_origin_alias(&target, &effective_target));
            let observations = DocumentObservations::from_html(&data.body_text);
            let page_type = classify_page(&effective_target, &observations);
            let graph_input =
                build_captured_graph_input(&target, data, &observations, depth, in_sitemap, policy);
            let links = if depth < max_depth && same_origin_as_requested {
                prioritise_representative_urls(discover_same_origin_links(
                    &effective_target,
                    &observations,
                    policy,
                ))
            } else {
                Vec::new()
            };
            // Resources are only inventoried from a complete body: a truncated document would
            // produce a partial resource list that must not be presented as the page's full set.
            let (page_resources, external_resources) =
                resources::discover_page_resources(&effective_target, &observations, policy);
            let external_links = super::discover_external_links(&effective_target, &observations);
            (
                PageCrawlStatus::Investigated,
                Some(effective_target),
                page_type,
                links,
                Some(graph_input),
                Some(crate::analysis::run_all(snapshot)),
                page_resources,
                external_resources,
                external_links,
            )
        }
        CollectorOutcome::Partial { data, .. } => {
            let effective_target =
                AuditTarget::parse(&data.final_url, policy).unwrap_or_else(|_| target.clone());
            let observations = DocumentObservations::from_html(&data.body_text);
            let page_type = classify_page(&effective_target, &observations);
            let graph =
                build_captured_graph_input(&target, data, &observations, depth, in_sitemap, policy);
            let report = crate::analysis::run_all(snapshot);
            (
                PageCrawlStatus::PartiallyInvestigated,
                Some(effective_target),
                page_type,
                Vec::new(),
                Some(graph),
                Some(report),
                Vec::new(),
                0,
                Vec::new(),
            )
        }
        CollectorOutcome::Failed { .. } | CollectorOutcome::Skipped { .. } => (
            PageCrawlStatus::Unreachable,
            None,
            PageType::Unknown,
            Vec::new(),
            Some(unreachable_graph_input(&target, depth, in_sitemap)),
            None,
            Vec::new(),
            0,
            Vec::new(),
        ),
    };

    let validator = extract_page_validator(snapshot);

    PageOutcome {
        target,
        final_target,
        depth,
        status,
        page_type,
        links,
        graph_input,
        report,
        http_status,
        resources,
        external_resources,
        external_links,
        browser_captured_at_unix_secs: None,
        validator,
    }
}

/// Maximum bytes read from any single subresource during reconnaissance.
const RESOURCE_BYTE_CAP: usize = 2 * 1024 * 1024;

/// Acquires one discovered resource under the crawl's budget and policy.
async fn acquire_resource(
    reference: ResourceRef,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
    cache: Arc<collection::CrawlHttpCache>,
) -> (ResourceObservation, Vec<ResourceRef>) {
    let cap = exec_budget.max_response_bytes.min(RESOURCE_BYTE_CAP);
    let fetch = collection::fetch_resource(
        &reference.url,
        policy,
        &cache,
        exec_budget.http_timeout,
        cap,
    )
    .await;
    let subresource_deps = match reference.kind {
        super::ResourceKind::Stylesheet => fetch.body_sample.as_deref().map_or_default(|sample| {
            resources::discover_css_dependencies(&reference.url, sample, policy)
        }),
        super::ResourceKind::Script => fetch.body_sample.as_deref().map_or_default(|sample| {
            resources::discover_js_dependencies(&reference.url, sample, policy)
        }),
        _ => Vec::new(),
    };
    let mut content_signals = fetch.body_sample.as_deref().map(|sample| {
        resources::inspect_text_resource(reference.kind, fetch.byte_len.unwrap_or(0), sample)
    });
    if let (Some(signals), Some(sample)) = (&mut content_signals, fetch.body_sample.as_deref())
        && signals.has_source_map_ref
        && let Some(map_target) = resources::extract_source_map_url(&reference.url, sample, policy)
    {
        let map_fetch = collection::fetch_resource(
            &map_target,
            policy,
            &cache,
            exec_budget
                .http_timeout
                .min(std::time::Duration::from_secs(3)),
            1024,
        )
        .await;
        signals.source_map_exposed = Some(map_fetch.status_code == Some(200));
    }
    let obs = ResourceObservation {
        url: reference.url.as_str().to_owned(),
        kind: reference.kind,
        status: if fetch.error.is_some() {
            ResourceStatus::Failed
        } else {
            ResourceStatus::Fetched
        },
        http_status: fetch.status_code,
        content_type: fetch.content_type,
        content_encoding: fetch.content_encoding,
        byte_len: fetch.byte_len,
        cache_control: fetch.cache_control,
        etag_present: Some(fetch.etag_present),
        last_modified_present: Some(fetch.last_modified_present),
        truncated: fetch.truncated,
        error: fetch.error,
        content_signals,
        content_hash: fetch.content_hash,
        sniffed_mime: fetch.sniffed_mime,
        image_dimensions: fetch.image_dimensions,
    };
    (obs, subresource_deps)
}

/// Acquires discovered resources with bounded concurrency, never beyond `remaining`.
///
/// Returns the observations, the number cancelled at the deadline and the number never scheduled
/// because the deadline expired first. Nothing is invented for a resource that was not acquired.
async fn acquire_resources(
    mut references: Vec<ResourceRef>,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
    remaining: std::time::Duration,
    global_limit: usize,
    cache: Arc<collection::CrawlHttpCache>,
    max_resources: usize,
) -> (
    Vec<ResourceObservation>,
    usize,
    usize,
    Vec<(String, ResourceRef)>,
) {
    let deadline = Instant::now() + remaining;
    let mut observations = Vec::new();
    let mut dep_edges = Vec::new();
    let mut seen_urls: HashSet<String> = references
        .iter()
        .map(|r| r.url.as_str().to_owned())
        .collect();
    let mut join: JoinSet<(ResourceObservation, Vec<ResourceRef>)> = JoinSet::new();
    let mut next = 0usize;

    while next < references.len() || !join.is_empty() {
        if Instant::now() >= deadline {
            break;
        }
        while next < references.len() && join.len() < global_limit && Instant::now() < deadline {
            let reference = references[next].clone();
            let cache = Arc::clone(&cache);
            join.spawn(
                async move { acquire_resource(reference, exec_budget, policy, cache).await },
            );
            next = next.saturating_add(1);
        }
        if join.is_empty() {
            break;
        }
        let Some(joined) = join.join_next().await else {
            break;
        };
        if let Ok((observation, deps)) = joined {
            let parent_url = observation.url.clone();
            observations.push(observation);
            for dep in deps {
                dep_edges.push((parent_url.clone(), dep.clone()));
                if references.len() < max_resources && seen_urls.insert(dep.url.as_str().to_owned())
                {
                    references.push(dep);
                }
            }
        }
    }

    let cancelled = join.len();
    if cancelled > 0 {
        join.abort_all();
        while join.join_next().await.is_some() {}
    }
    let unscheduled = references.len().saturating_sub(next);
    (observations, cancelled, unscheduled, dep_edges)
}

fn extract_page_validator(
    snapshot: &crate::domain::EvidenceSnapshot,
) -> Option<super::PageValidator> {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) =
        &snapshot.http
    else {
        return None;
    };
    let etag = data.first_header_value("etag").map(str::to_owned);
    let last_modified = data.first_header_value("last-modified").map(str::to_owned);
    (etag.is_some() || last_modified.is_some()).then(|| super::PageValidator {
        url: data.final_url.clone(),
        etag,
        last_modified,
        cached_page: None,
    })
}

/// Mutable state of one crawl: configuration, the scheduling frontier, in-flight acquisitions
/// and everything harvested so far.
///
/// The scheduler is one state machine, so its state lives in one place. Each method owns one
/// transition (fill workers, absorb an outcome, abort at the deadline, checkpoint, finish) and
/// states the invariant it protects, instead of all of them sharing one long function scope.
struct CrawlRun<'a> {
    seed: AuditTarget,
    crawl_budget: CrawlBudget,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
    strategy: super::CrawlStrategy,
    known_validators: &'a super::KnownValidators,
    prior_cache: &'a super::PriorPageCache,
    observer: super::CrawlObserver<'a>,
    store: Option<&'a crate::evidence_store::EvidenceStore>,
    run_id: Option<&'a str>,
    started: Instant,
    crawl_deadline: tokio::time::Instant,
    global_limit: usize,
    per_origin_limit: usize,
    effective_limit: usize,
    backoff_ms: u64,
    backoff_until: Option<Instant>,
    frontier: CrawlFrontier,
    sitemap_urls: HashSet<String>,
    robots_outcome: super::robots::RobotsOutcome,
    robots_rules: Arc<super::robots::RobotsRules>,
    robots_evidence: super::robots::RobotsEvidence,
    sitemap_evidences: Vec<super::sitemap::SitemapEvidence>,
    cache: Arc<collection::CrawlHttpCache>,
    pages: Vec<DiscoveredPage>,
    page_reports: Vec<(AuditTarget, PageType, AuditReport)>,
    page_diagnostics: Vec<super::PageDiagnostics>,
    page_validators: Vec<super::PageValidator>,
    graph_inputs: Vec<GraphPageInput>,
    in_flight: JoinSet<PageOutcome>,
    in_flight_entries: HashMap<tokio::task::Id, super::frontier::FrontierEntry>,
    per_origin_in_flight: HashMap<String, usize>,
    pending: Vec<super::frontier::FrontierEntry>,
    fetched: usize,
    analysed_pages: usize,
    failed_pages: usize,
    cancelled: usize,
    robots_blocked: usize,
    resource_refs: HashMap<String, ResourceRef>,
    page_resources: Vec<resources::PageResourceEdge>,
    external_resources: usize,
    seen_final_urls: HashSet<String>,
    budget_exhausted: bool,
    deadline_reached: bool,
    aborted_in_flight: Vec<super::frontier::FrontierEntry>,
}

/// Runs the bounded, concurrent, same-origin crawl described by `request`.
///
/// Optional [`crate::evidence_store::EvidenceStore`] checkpoint persistence provides streaming
/// progress and interrupted-scan recovery.
pub(super) async fn run_crawl(request: super::CrawlRequest<'_>) -> CrawlSummary {
    let mut run = CrawlRun::new(request);
    run.restore_checkpoint().await;
    run.prepare().await;
    run.drive().await;
    run.persist_final_checkpoint().await;
    run.finish().await
}

impl<'a> CrawlRun<'a> {
    fn new(request: super::CrawlRequest<'a>) -> Self {
        let super::CrawlRequest {
            seed,
            crawl_budget,
            exec_budget,
            policy,
            strategy,
            known_validators,
            prior_cache,
            checkpoint,
            observer,
        } = request;
        let (store, run_id) = match checkpoint {
            Some((evidence_store, run_id)) => (Some(evidence_store), run_id),
            None => (None, None),
        };
        let started = Instant::now();
        let global_limit = exec_budget.max_concurrency.max(1);
        let queue_bound = crawl_budget.max_pages.saturating_mul(4).clamp(32, 4096);
        Self {
            seed,
            crawl_budget,
            exec_budget,
            policy,
            strategy,
            known_validators,
            prior_cache,
            observer,
            store,
            run_id,
            started,
            crawl_deadline: tokio::time::Instant::from_std(started) + crawl_budget.max_duration,
            global_limit,
            per_origin_limit: global_limit.clamp(1, MAX_PER_ORIGIN),
            effective_limit: global_limit,
            backoff_ms: 0,
            backoff_until: None,
            frontier: CrawlFrontier::new(queue_bound),
            sitemap_urls: HashSet::new(),
            robots_outcome: super::robots::RobotsOutcome::Unavailable,
            robots_rules: Arc::new(super::robots::RobotsRules::parse("")),
            robots_evidence: super::robots::RobotsEvidence::default(),
            sitemap_evidences: Vec::new(),
            cache: Arc::new(collection::CrawlHttpCache::new(global_limit.max(2))),
            pages: Vec::new(),
            page_reports: Vec::new(),
            page_diagnostics: Vec::new(),
            page_validators: Vec::new(),
            graph_inputs: Vec::new(),
            in_flight: JoinSet::new(),
            in_flight_entries: HashMap::new(),
            per_origin_in_flight: HashMap::new(),
            pending: Vec::new(),
            fetched: 0,
            analysed_pages: 0,
            failed_pages: 0,
            cancelled: 0,
            robots_blocked: 0,
            resource_refs: HashMap::new(),
            page_resources: Vec::new(),
            external_resources: 0,
            seen_final_urls: HashSet::new(),
            budget_exhausted: false,
            deadline_reached: false,
            aborted_in_flight: Vec::new(),
        }
    }

    /// Re-queues work saved by an interrupted crawl of the same seed.
    async fn restore_checkpoint(&mut self) {
        // An unreadable checkpoint must be visible: silently treating it as "no checkpoint"
        // would present a cold restart as if nothing had ever been saved.
        let restored_checkpoint = match self.store {
            Some(evidence_store) => {
                match evidence_store.load_checkpoint(self.seed.as_str()).await {
                    Ok(checkpoint) => checkpoint,
                    Err(error) => {
                        tracing::warn!(%error, self.seed = self.seed.as_str(), "crawl checkpoint unreadable; starting cold");
                        (self.observer)(super::CrawlProgressEvent::InternalError {
                            message: format!(
                                "failed to load crawl checkpoint; starting cold: {error}"
                            ),
                        });
                        None
                    }
                }
            }
            None => None,
        };
        if let Some(checkpoint) = restored_checkpoint {
            // Checkpoint visitation does not prove that diagnostic evidence was committed
            // for the active run, so restored URLs remain eligible for acquisition.
            let entries = if checkpoint.frontier_entries.is_empty() {
                checkpoint
                    .frontier_urls
                    .iter()
                    .map(|raw_url| (raw_url.as_str(), 1, DiscoverySource::PreviousRun))
                    .collect::<Vec<_>>()
            } else {
                checkpoint
                    .frontier_entries
                    .iter()
                    .map(|entry| (entry.url.as_str(), entry.depth, entry.source))
                    .collect::<Vec<_>>()
            };
            for (raw_url, depth, source) in entries {
                if let Ok(target) = AuditTarget::parse(raw_url, self.policy) {
                    let _ = self.frontier.enqueue(target, depth, source);
                }
            }
            for entry in checkpoint.in_flight_entries {
                if let Ok(target) = AuditTarget::parse(&entry.url, self.policy) {
                    let _ = self.frontier.enqueue(target, entry.depth, entry.source);
                }
            }
        }
    }

    /// Consults the exclusion file, queues the seed and any sitemap URLs.
    ///
    /// Robots and sitemap retrieval share the crawl deadline. A failed or timed-out retrieval is
    /// recorded as such rather than read as "everything is allowed".
    async fn prepare(&mut self) {
        // The exclusion file is consulted once per crawl, before any page is fetched. A failure to
        // retrieve it is recorded rather than assumed to mean "everything is allowed".
        let (robots_outcome, robots_rules, robots_evidence) = match tokio::time::timeout_at(
            self.crawl_deadline,
            robots::fetch_robots_with_evidence(&self.seed, &self.exec_budget, self.policy),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => (
                super::robots::RobotsOutcome::Unavailable,
                super::robots::RobotsRules::parse(""),
                super::robots::RobotsEvidence::default(),
            ),
        };
        self.robots_outcome = robots_outcome;
        self.robots_rules = Arc::new(robots_rules);
        self.robots_evidence = robots_evidence;

        let _ = self
            .frontier
            .enqueue(self.seed.clone(), 0, DiscoverySource::Seed);
        (self.observer)(super::CrawlProgressEvent::Discovered {
            url: self.seed.as_str().to_owned(),
            depth: 0,
            source: DiscoverySource::Seed,
        });
        if self.crawl_budget.max_depth > 0
            && self.crawl_budget.max_pages > 1
            && let Ok((seeded_urls, evidences)) = tokio::time::timeout_at(
                self.crawl_deadline,
                super::seed_sitemap_urls_and_evidence_with_robots(
                    &self.seed,
                    self.robots_rules.sitemaps(),
                    self.exec_budget,
                    self.policy,
                ),
            )
            .await
        {
            self.sitemap_evidences = evidences;
            for url in seeded_urls {
                self.sitemap_urls.insert(url.as_str().to_owned());
                if self
                    .frontier
                    .enqueue(url.clone(), 1, DiscoverySource::Sitemap)
                    == EnqueueOutcome::Enqueued
                {
                    (self.observer)(super::CrawlProgressEvent::Discovered {
                        url: url.as_str().to_owned(),
                        depth: 1,
                        source: DiscoverySource::Sitemap,
                    });
                }
            }
        }
    }

    /// Time left before the crawl duration budget is spent.
    fn remaining_budget(&self) -> std::time::Duration {
        self.crawl_budget
            .max_duration
            .saturating_sub(self.started.elapsed())
    }

    /// Sleeps out a throttling backoff window, bounded by the crawl budget.
    ///
    /// Returns `false` when the budget ran out while waiting, after marking the deadline reached.
    async fn wait_out_backoff(&mut self) -> bool {
        let Some(until) = self.backoff_until.take() else {
            return true;
        };
        let now = Instant::now();
        if until <= now {
            return true;
        }
        let remaining = self.remaining_budget();
        if remaining.is_zero() {
            self.deadline_reached = true;
            return false;
        }
        tokio::time::sleep((until - now).min(remaining)).await;
        true
    }

    /// Starts one acquisition for `entry` and tracks it as in flight.
    fn spawn_page(
        &mut self,
        entry: super::frontier::FrontierEntry,
        remaining: std::time::Duration,
    ) {
        let origin = origin_key(&entry.target);
        *self.per_origin_in_flight.entry(origin).or_insert(0) += 1;
        self.fetched = self.fetched.saturating_add(1);
        let in_sitemap = self.sitemap_urls.contains(entry.target.as_str());
        let schedule = PageSchedule {
            exec_budget: self.exec_budget,
            policy: self.policy,
            max_depth: self.crawl_budget.max_depth,
            strategy: self.strategy,
        };
        let target_for_task = entry.target.clone();
        let depth_for_task = entry.depth;
        let task_cache = Arc::clone(&self.cache);
        let prior = self
            .known_validators
            .get(target_for_task.as_str())
            .cloned()
            .zip(self.prior_cache.get(target_for_task.as_str()).cloned());
        let handle = self.in_flight.spawn(async move {
            acquire_page(
                target_for_task,
                depth_for_task,
                remaining,
                schedule,
                in_sitemap,
                task_cache,
                prior,
            )
            .await
        });
        self.in_flight_entries.insert(handle.id(), entry);
    }

    /// Starts acquisitions while budget, backpressure and origin capacity allow.
    ///
    /// Invariant: a depth `d + 1` task never starts while a depth `d` task is in flight, so
    /// shallower discoveries always win before deeper URLs are popped.
    async fn fill_workers(&mut self) {
        // Fill the worker pool while budget, backpressure, and origin capacity allow.
        while !self.deadline_reached
            && self.in_flight.len() < self.effective_limit
            && self.fetched < self.crawl_budget.max_pages
        {
            if !self.wait_out_backoff().await {
                break;
            }
            let Some(entry) = take_spawnable(
                &mut self.frontier,
                &mut self.pending,
                &self.per_origin_in_flight,
                self.per_origin_limit,
            ) else {
                break;
            };
            // Hard BFS layer barrier: never start depth d+1 while any depth d task is still
            // in flight, so shallower discoveries always win before deeper URLs are popped.
            if self
                .in_flight_entries
                .values()
                .map(|active| active.depth)
                .min()
                .is_some_and(|active_depth| entry.depth > active_depth)
            {
                self.pending.push(entry);
                break;
            }
            let remaining = self.remaining_budget();
            if remaining.is_zero() {
                self.deadline_reached = true;
                // Put the entry back so it is accounted for as skipped, not lost.
                self.pending.push(entry);
                break;
            }
            if !self
                .robots_rules
                .allows(&robots::path_and_query(&entry.target))
            {
                self.robots_blocked = self.robots_blocked.saturating_add(1);
                continue;
            }
            let remaining = if self.fetched > 0
                && let Some(delay) = self.robots_rules.crawl_delay()
            {
                tokio::time::sleep(delay.min(remaining)).await;
                let left = self.remaining_budget();
                if left.is_zero() {
                    self.deadline_reached = true;
                    self.pending.push(entry);
                    break;
                }
                left
            } else {
                remaining
            };
            self.spawn_page(entry, remaining);
        }
    }

    /// Cancels every in-flight acquisition and records its page as skipped by budget.
    ///
    /// No acquisition may outlive the crawl deadline. Aborting the tasks drops the adapter
    /// guards, which terminate any child process group. The entries are kept in
    /// `aborted_in_flight` so the final checkpoint can resume them.
    async fn abort_in_flight(&mut self) {
        self.cancelled = self.cancelled.saturating_add(self.in_flight.len());
        self.in_flight.abort_all();
        while self.in_flight.join_next().await.is_some() {}
        for (_, entry) in self.in_flight_entries.drain() {
            self.aborted_in_flight.push(entry.clone());
            self.pages.push(DiscoveredPage {
                url: entry.target,
                page_type: PageType::Unknown,
                depth: entry.depth,
                status: PageCrawlStatus::SkippedBudget,
            });
        }
    }

    /// Drives the scheduler until the frontier is exhausted, the budget is spent or the
    /// deadline passes.
    async fn drive(&mut self) {
        loop {
            if self.started.elapsed() >= self.crawl_budget.max_duration {
                self.deadline_reached = true;
            }
            self.fill_workers().await;
            if self.in_flight.is_empty() {
                break;
            }
            if self.deadline_reached {
                self.abort_in_flight().await;
                break;
            }
            let Ok(next) =
                tokio::time::timeout_at(self.crawl_deadline, self.in_flight.join_next_with_id())
                    .await
            else {
                self.deadline_reached = true;
                self.abort_in_flight().await;
                break;
            };
            let Some(joined) = next else {
                break;
            };
            match joined {
                Ok((id, outcome)) => {
                    self.in_flight_entries.remove(&id);
                    self.absorb_outcome(outcome);
                }
                Err(join_err) => {
                    self.absorb_join_error(&join_err);
                    continue;
                }
            }
            self.checkpoint_progress().await;
        }
    }

    /// Records a page task that panicked or was cancelled as unreachable.
    fn absorb_join_error(&mut self, join_err: &tokio::task::JoinError) {
        if let Some(entry) = self.in_flight_entries.remove(&join_err.id()) {
            if let Some(count) = self
                .per_origin_in_flight
                .get_mut(&origin_key(&entry.target))
            {
                *count = count.saturating_sub(1);
            }
            self.failed_pages = self.failed_pages.saturating_add(1);
            self.pages.push(DiscoveredPage {
                url: entry.target,
                page_type: PageType::Unknown,
                depth: entry.depth,
                status: PageCrawlStatus::Unreachable,
            });
        }
    }

    /// Stores the page's HTTP validators, with cached evidence when the page was analysed.
    fn record_validator(&mut self, outcome: &mut PageOutcome) {
        if let Some(mut val) = outcome.validator.take() {
            if matches!(
                outcome.status,
                PageCrawlStatus::Investigated
                    | PageCrawlStatus::PartiallyInvestigated
                    | PageCrawlStatus::ReusedEvidence
            ) {
                val.cached_page = Some(super::CachedPageEvidence {
                    rules_version: super::CACHE_RULES_VERSION,
                    config_fingerprint: super::compute_cache_fingerprint(
                        self.policy,
                        self.strategy,
                        self.crawl_budget.max_depth,
                    ),
                    browser_captured_at_unix_secs: outcome.browser_captured_at_unix_secs,
                    page_type: outcome.page_type,
                    links: outcome.links.clone(),
                    resources: outcome.resources.clone(),
                    external_resources: outcome.external_resources,
                    graph_input: outcome.graph_input.clone(),
                    report: outcome.report.clone(),
                    http_status: outcome.http_status,
                    external_links: outcome.external_links.clone(),
                });
            }
            self.page_validators.push(val);
        }
    }

    /// Queues same-origin links discovered at `depth`, flagging an exhausted queue bound.
    fn queue_links(&mut self, links: Vec<AuditTarget>, depth: usize) {
        for link in links {
            match self
                .frontier
                .enqueue(link.clone(), depth, DiscoverySource::Link)
            {
                EnqueueOutcome::QueueFull => self.budget_exhausted = true,
                EnqueueOutcome::Enqueued => {
                    (self.observer)(super::CrawlProgressEvent::Discovered {
                        url: link.as_str().to_owned(),
                        depth,
                        source: DiscoverySource::Link,
                    });
                }
                EnqueueOutcome::Duplicate => {}
            }
        }
    }

    /// Records the resources a page references; each shared resource is fetched once later.
    fn queue_resources(&mut self, page: &AuditTarget, references: Vec<ResourceRef>) {
        for reference in references {
            self.page_resources.push(resources::PageResourceEdge {
                page_url: page.as_str().to_owned(),
                resource_url: reference.url.as_str().to_owned(),
                kind: reference.kind,
            });
            self.resource_refs
                .entry(reference.url.as_str().to_owned())
                .or_insert(reference);
        }
    }

    /// Halves concurrency and backs off after throttling (429 or 503); recovers on success.
    fn adapt_concurrency(&mut self, http_status: Option<u16>) {
        if matches!(http_status, Some(429 | 503)) {
            self.effective_limit = (self.effective_limit / 2).max(1);
            self.backoff_ms = if self.backoff_ms == 0 {
                200
            } else {
                (self.backoff_ms * 2).min(5_000)
            };
            self.backoff_until =
                Some(Instant::now() + std::time::Duration::from_millis(self.backoff_ms));
        } else if matches!(http_status, Some(200..=399)) {
            self.backoff_ms = 0;
            self.backoff_until = None;
            self.effective_limit = (self.effective_limit + 1).min(self.global_limit);
        }
    }

    /// Folds one finished acquisition into the crawl: queues new links, harvests resources,
    /// diagnostics and reports, adapts concurrency to throttling, and records the page.
    fn absorb_outcome(&mut self, mut outcome: PageOutcome) {
        if let Some(count) = self
            .per_origin_in_flight
            .get_mut(&origin_key(&outcome.target))
        {
            *count = count.saturating_sub(1);
        }

        self.record_validator(&mut outcome);
        let is_duplicate_final = outcome.final_target.as_ref().is_some_and(|final_target| {
            self.frontier.mark_seen(final_target);
            !self
                .seen_final_urls
                .insert(final_target.as_str().to_owned())
        });

        if is_duplicate_final {
            self.page_diagnostics
                .push(super::PageDiagnostics::from_report(
                    outcome.target.as_str(),
                    outcome.http_status,
                    outcome.page_type,
                    outcome.status,
                    None,
                ));
        } else {
            self.queue_links(outcome.links, outcome.depth + 1);
            self.queue_resources(&outcome.target, outcome.resources);
            self.external_resources = self
                .external_resources
                .saturating_add(outcome.external_resources);
            if let Some(input) = outcome.graph_input {
                self.graph_inputs.push(input);
            }
            let mut diag = super::PageDiagnostics::from_report(
                outcome.target.as_str(),
                outcome.http_status,
                outcome.page_type,
                outcome.status,
                outcome.report.as_ref(),
            );
            diag.external_links = outcome.external_links;
            self.page_diagnostics.push(diag);
            if let Some(report) = outcome.report {
                let report_target = outcome
                    .final_target
                    .unwrap_or_else(|| outcome.target.clone());
                self.page_reports
                    .push((report_target, outcome.page_type, report));
            }
        }
        let completed_url = outcome.target.as_str().to_owned();
        let completed_status = outcome.status;
        self.adapt_concurrency(outcome.http_status);
        if matches!(
            completed_status,
            PageCrawlStatus::Investigated
                | PageCrawlStatus::PartiallyInvestigated
                | PageCrawlStatus::ReusedEvidence
        ) {
            self.analysed_pages = self.analysed_pages.saturating_add(1);
        } else if completed_status == PageCrawlStatus::Unreachable {
            self.failed_pages = self.failed_pages.saturating_add(1);
        }
        self.pages.push(DiscoveredPage {
            url: outcome.target,
            page_type: outcome.page_type,
            depth: outcome.depth,
            status: completed_status,
        });
        self.frontier.mark_completed(&completed_url);
        (self.observer)(super::CrawlProgressEvent::PageCompleted {
            url: completed_url,
            status: completed_status,
            completed_pages: self.pages.len(),
            analysed_pages: self.analysed_pages,
            failed_pages: self.failed_pages,
        });
    }

    /// Saves a progress checkpoint every tenth completed page.
    async fn checkpoint_progress(&mut self) {
        if let Some(evidence_store) = self.store
            && self.pages.len().is_multiple_of(10)
        {
            let cp = crate::evidence_store::CrawlCheckpoint {
                application: self.seed.as_str().to_owned(),
                run_id: self.run_id.unwrap_or("scan-in-progress").to_owned(),
                frontier_urls: self.frontier.queued_urls(),
                frontier_entries: self
                    .frontier
                    .queued_entries()
                    .into_iter()
                    .map(
                        |(url, depth, source)| crate::evidence_store::CrawlCheckpointEntry {
                            url,
                            depth,
                            source,
                        },
                    )
                    .collect(),
                in_flight_entries: Vec::new(),
                visited_urls: self.frontier.completed_urls(),
                updated_at_unix_secs: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
            };
            if let Err(error) = evidence_store.save_checkpoint(&cp).await {
                self.budget_exhausted = true;
                (self.observer)(super::CrawlProgressEvent::InternalError {
                    message: format!("failed to persist crawl checkpoint: {error}"),
                });
            }
        }
    }

    /// Persists remaining work, or clears the checkpoint when the crawl finished cleanly.
    async fn persist_final_checkpoint(&mut self) {
        if let Some(evidence_store) = self.store {
            let mut remaining_frontier = self.frontier.queued_urls();
            for entry in &self.pending {
                remaining_frontier.push(entry.target.as_str().to_owned());
            }
            remaining_frontier.extend(
                self.aborted_in_flight
                    .iter()
                    .map(|entry| entry.target.as_str().to_owned()),
            );
            if !remaining_frontier.is_empty() || self.budget_exhausted || self.deadline_reached {
                let mut frontier_entries = self
                    .frontier
                    .queued_entries()
                    .into_iter()
                    .map(
                        |(url, depth, source)| crate::evidence_store::CrawlCheckpointEntry {
                            url,
                            depth,
                            source,
                        },
                    )
                    .collect::<Vec<_>>();
                frontier_entries.extend(self.pending.iter().map(|entry| {
                    crate::evidence_store::CrawlCheckpointEntry {
                        url: entry.target.as_str().to_owned(),
                        depth: entry.depth,
                        source: entry.source,
                    }
                }));
                frontier_entries.extend(self.aborted_in_flight.iter().map(|entry| {
                    crate::evidence_store::CrawlCheckpointEntry {
                        url: entry.target.as_str().to_owned(),
                        depth: entry.depth,
                        source: entry.source,
                    }
                }));
                let cp = crate::evidence_store::CrawlCheckpoint {
                    application: self.seed.as_str().to_owned(),
                    run_id: self.run_id.unwrap_or("scan-interrupted").to_owned(),
                    frontier_urls: remaining_frontier,
                    frontier_entries,
                    in_flight_entries: self
                        .pending
                        .iter()
                        .chain(self.aborted_in_flight.iter())
                        .map(|entry| crate::evidence_store::CrawlCheckpointEntry {
                            url: entry.target.as_str().to_owned(),
                            depth: entry.depth,
                            source: entry.source,
                        })
                        .collect(),
                    visited_urls: self.frontier.completed_urls(),
                    updated_at_unix_secs: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
                };
                if let Err(error) = evidence_store.save_checkpoint(&cp).await {
                    self.budget_exhausted = true;
                    (self.observer)(super::CrawlProgressEvent::InternalError {
                        message: format!("failed to persist crawl checkpoint: {error}"),
                    });
                }
            } else if let Err(error) = evidence_store.clear_checkpoint(self.seed.as_str()).await {
                self.budget_exhausted = true;
                (self.observer)(super::CrawlProgressEvent::InternalError {
                    message: format!("failed to clear crawl checkpoint: {error}"),
                });
            }
        }
    }

    /// Records work that was never acquired as skipped instead of dropping it silently.
    fn drain_unacquired(&mut self) {
        // Anything still queued was not acquired. Record it explicitly instead of dropping it.
        while let Some(entry) = self.frontier.pop() {
            self.budget_exhausted = true;
            self.pages.push(DiscoveredPage {
                url: entry.target,
                page_type: PageType::Unknown,
                depth: entry.depth,
                status: PageCrawlStatus::SkippedBudget,
            });
        }
        for entry in std::mem::take(&mut self.pending) {
            self.budget_exhausted = true;
            self.pages.push(DiscoveredPage {
                url: entry.target,
                page_type: PageType::Unknown,
                depth: entry.depth,
                status: PageCrawlStatus::SkippedBudget,
            });
        }
    }

    /// Acquires shared resources, runs graph analysis and assembles the final summary.
    async fn finish(mut self) -> CrawlSummary {
        self.drain_unacquired();
        self.pages
            .sort_by(|left, right| left.url.as_str().cmp(right.url.as_str()));
        self.page_reports
            .sort_by(|left, right| left.0.as_str().cmp(right.0.as_str()));
        let complete = !self.budget_exhausted && !self.deadline_reached && self.cancelled == 0;

        let (resource_observations, resource_coverage) = self.acquire_shared_resources().await;
        let coverage = self.coverage(complete, resource_coverage);

        self.page_resources.sort();
        self.page_resources.dedup();
        self.page_diagnostics
            .sort_by(|left, right| left.url.cmp(&right.url));
        let mut systemic_issues = cluster_systemic_issues(&self.page_reports);
        systemic_issues.extend(super::cluster_failed_resource_dependencies(
            &resource_observations,
            &self.page_resources,
            &self.pages,
        ));
        let graph_results = self
            .analyse_graph(complete, resource_coverage, &resource_observations)
            .await;
        let analysis_totals =
            aggregate_analysis_totals_with_graph(&self.page_reports, &graph_results);

        CrawlSummary {
            seed: self.seed,
            pages: self.pages,
            systemic_issues,
            budget_exhausted: self.budget_exhausted,
            graph_results,
            coverage,
            resources: resource_observations,
            page_resources: self.page_resources,
            analysis_totals,
            page_diagnostics: self.page_diagnostics,
            page_validators: self.page_validators,
        }
    }

    /// Fetches each shared resource once, after the page population is known, so a stylesheet
    /// referenced by every page costs one request rather than one per page.
    async fn acquire_shared_resources(&mut self) -> (Vec<ResourceObservation>, ResourceCoverage) {
        // Shared resources are acquired once per crawl, after the page population is known, so a
        // stylesheet referenced by every page costs one request rather than one per page.
        let mut queued_resources: Vec<ResourceRef> = std::mem::take(&mut self.resource_refs)
            .into_values()
            .collect();
        queued_resources.sort_by(|left, right| left.url.as_str().cmp(right.url.as_str()));
        let discovered_resources = queued_resources.len();
        let max_resources = self
            .crawl_budget
            .max_pages
            .saturating_mul(8)
            .clamp(32, 1024);
        queued_resources.truncate(max_resources);
        let skipped_by_bound = discovered_resources.saturating_sub(queued_resources.len());

        let remaining_for_resources = self
            .crawl_budget
            .max_duration
            .saturating_sub(self.started.elapsed());
        let (mut resource_observations, resource_cancelled, resource_unscheduled, css_dep_edges) =
            if remaining_for_resources.is_zero() || queued_resources.is_empty() {
                (Vec::new(), 0, queued_resources.len(), Vec::new())
            } else {
                acquire_resources(
                    queued_resources,
                    self.exec_budget,
                    self.policy,
                    remaining_for_resources,
                    self.global_limit,
                    Arc::clone(&self.cache),
                    max_resources,
                )
                .await
            };
        for (parent_css_url, child_dep) in css_dep_edges {
            let referencing_pages: Vec<String> = self
                .page_resources
                .iter()
                .filter(|edge| edge.resource_url == parent_css_url)
                .map(|edge| edge.page_url.clone())
                .collect();
            for page_url in referencing_pages {
                self.page_resources.push(resources::PageResourceEdge {
                    page_url,
                    resource_url: child_dep.url.as_str().to_owned(),
                    kind: child_dep.kind,
                });
            }
        }
        resource_observations.sort_by(|left, right| left.url.cmp(&right.url));
        let fetched_resources = resource_observations
            .iter()
            .filter(|observation| observation.status == ResourceStatus::Fetched)
            .count();
        let failed_resources = resource_observations
            .iter()
            .filter(|observation| observation.status == ResourceStatus::Failed)
            .count();
        let truncated_resources = resource_observations
            .iter()
            .filter(|observation| observation.truncated)
            .count();
        let resource_coverage = ResourceCoverage {
            discovered_resources,
            fetched_resources,
            failed_resources,
            skipped_resources: skipped_by_bound.saturating_add(resource_unscheduled),
            cancelled_resources: resource_cancelled,
            truncated_resources,
            external_refused: self.external_resources,
            max_resources,
        };
        (resource_observations, resource_coverage)
    }

    /// Summarises what the crawl covered, so omissions are explicit rather than implied.
    fn coverage(&self, complete: bool, resource_coverage: ResourceCoverage) -> CrawlCoverage {
        let failed_urls = self
            .pages
            .iter()
            .filter(|page| page.status == PageCrawlStatus::Unreachable)
            .count();
        let reused_evidence_urls = self
            .pages
            .iter()
            .filter(|page| page.status == PageCrawlStatus::ReusedEvidence)
            .count();
        let analysed_urls = self
            .pages
            .iter()
            .filter(|page| {
                matches!(
                    page.status,
                    PageCrawlStatus::Investigated
                        | PageCrawlStatus::PartiallyInvestigated
                        | PageCrawlStatus::ReusedEvidence
                )
            })
            .count();
        let skipped_budget_urls = self
            .pages
            .iter()
            .filter(|page| page.status == PageCrawlStatus::SkippedBudget)
            .count();
        let fetched_urls = self
            .pages
            .iter()
            .filter(|page| {
                matches!(
                    page.status,
                    PageCrawlStatus::Investigated | PageCrawlStatus::PartiallyInvestigated
                )
            })
            .count()
            .saturating_add(failed_urls);
        CrawlCoverage {
            discovered_urls: self.pages.len().saturating_add(self.robots_blocked),
            fetched_urls,
            analysed_urls,
            failed_urls,
            skipped_budget_urls,
            cancelled_urls: self.cancelled,
            robots_blocked_urls: self.robots_blocked,
            reused_evidence_urls,
            unknown_urls: self
                .pages
                .iter()
                .filter(|page| page.status == PageCrawlStatus::Unknown)
                .count(),
            robots: self.robots_outcome,
            queue_rejections: self.frontier.queue_full_count(),
            duplicate_offers: self.frontier.duplicate_count(),
            max_pages: self.crawl_budget.max_pages,
            max_depth: self.crawl_budget.max_depth,
            complete,
            resources: resource_coverage,
        }
    }

    /// Probes origin-level well-known paths and runs the application-graph analysers.
    async fn analyse_graph(
        &self,
        complete: bool,
        resource_coverage: ResourceCoverage,
        resource_observations: &[ResourceObservation],
    ) -> Vec<crate::domain::AnalyserResult> {
        // Origin-level well-known probes (security.txt, llms.txt, …) feed the site rules.
        // A dedicated small budget keeps the probes bounded independently of the crawl spend.
        let probe_budget = ExecutionBudget {
            audit_timeout: self
                .exec_budget
                .audit_timeout
                .min(std::time::Duration::from_secs(20)),
            http_timeout: self
                .exec_budget
                .http_timeout
                .min(std::time::Duration::from_secs(10)),
            ..self.exec_budget
        };
        let origin_probes = crate::collection::ProbeCollector::default()
            .collect_origin_probes(&self.seed, self.policy, &probe_budget, &[])
            .await;

        let graph = ApplicationGraph::from_pages(&self.graph_inputs, complete);
        let mut graph_results = crate::analysis::graph::analyse_with_site_evidence(
            &graph,
            Some(&self.robots_evidence),
            &self.sitemap_evidences,
            Some(&origin_probes),
        );
        if !resource_observations.is_empty() {
            let resource_coverage_complete = complete
                && resource_coverage.skipped_resources == 0
                && resource_coverage.cancelled_resources == 0
                && resource_coverage.failed_resources == 0
                && resource_coverage.truncated_resources == 0;
            graph_results.push(resources::analyse_resource_observations_with_coverage(
                resource_observations,
                &self.page_resources,
                resource_coverage_complete,
            ));
        }
        graph_results
    }
}

/// Runs headless browser collection on up to `sample_limit` investigated pages
/// from `summary`, prioritising distinct [`PageType`] templates, and merges
/// runtime and functional findings into `summary`.
pub async fn sample_browser_on_crawl(
    summary: &mut CrawlSummary,
    sample_limit: usize,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
) {
    if sample_limit == 0 {
        return;
    }

    let selected = select_browser_sample_pages(&summary.pages, sample_limit);
    let started = Instant::now();
    let mut browser_reports: Vec<(AuditTarget, PageType, AuditReport)> = Vec::new();

    for page in selected {
        let remaining = exec_budget.audit_timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }
        let outcome = crate::adapters::browser::run_browser_with_policy(
            &page.url,
            remaining.min(std::time::Duration::from_secs(25)),
            policy,
        )
        .await;
        let snapshot = crate::domain::EvidenceSnapshot {
            target: page.url.clone(),
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Skipped {
                reason: "already acquired during crawl".to_owned(),
            },
            tls: CollectorOutcome::Skipped {
                reason: "not collected in browser sample pass".to_owned(),
            },
            browser: outcome,
            lighthouse: CollectorOutcome::Skipped {
                reason: "not collected in browser sample pass".to_owned(),
            },
            axe: CollectorOutcome::Skipped {
                reason: "not collected in browser sample pass".to_owned(),
            },
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let browser_res = crate::analysis::browser::analyse(&snapshot);
        let func_res = crate::analysis::journeys::analyse_functional_behaviour(&snapshot);
        let merged = merge_browser_analyser_results(&page.url, browser_res, func_res);
        merge_into_crawl_summary(summary, &page.url, &merged);
        browser_reports.push((
            page.url.clone(),
            page.page_type,
            AuditReport {
                schema_version: crate::analysis::REPORT_SCHEMA_VERSION.to_owned(),
                target: page.url,
                captured_at_unix_secs: 0,
                http: snapshot.http,
                level2_collectors: Vec::new(),
                analysers: vec![merged],
                summary: crate::analysis::AuditSummary::default(),
                rendered_history: None,
                ai_synthesis: None,
            },
        ));
    }

    if browser_reports.len() >= 2 {
        summary
            .systemic_issues
            .extend(cluster_systemic_issues(&browser_reports));
    }
}

fn select_browser_sample_pages(pages: &[DiscoveredPage], limit: usize) -> Vec<DiscoveredPage> {
    let eligible: Vec<&DiscoveredPage> = pages
        .iter()
        .filter(|p| {
            matches!(
                p.status,
                PageCrawlStatus::Investigated | PageCrawlStatus::PartiallyInvestigated
            )
        })
        .collect();
    let mut selected = Vec::new();
    let mut seen_types = HashSet::new();
    for page in &eligible {
        if selected.len() >= limit {
            break;
        }
        if seen_types.insert(page.page_type) {
            selected.push((*page).clone());
        }
    }
    for page in eligible {
        if selected.len() >= limit {
            break;
        }
        if !selected.iter().any(|s| s.url == page.url) {
            selected.push(page.clone());
        }
    }
    selected
}

fn merge_browser_analyser_results(
    _url: &AuditTarget,
    mut a: crate::domain::AnalyserResult,
    b: crate::domain::AnalyserResult,
) -> crate::domain::AnalyserResult {
    a.findings.extend(b.findings);
    a.checks.extend(b.checks);
    a
}

fn merge_into_crawl_summary(
    summary: &mut CrawlSummary,
    url: &AuditTarget,
    res: &crate::domain::AnalyserResult,
) {
    let (mut passed, mut failed, mut skipped, mut unavailable) = (0usize, 0usize, 0usize, 0usize);
    for check in &res.checks {
        match check {
            crate::domain::CheckStatus::Passed { .. } => passed += 1,
            crate::domain::CheckStatus::Failed { .. } => failed += 1,
            crate::domain::CheckStatus::Skipped { .. } => skipped += 1,
            crate::domain::CheckStatus::Unavailable { .. } => unavailable += 1,
        }
    }
    if let Some(diag) = summary
        .page_diagnostics
        .iter_mut()
        .find(|d| d.url == url.as_str())
    {
        diag.checks_passed = diag.checks_passed.saturating_add(passed);
        diag.checks_failed = diag.checks_failed.saturating_add(failed);
        diag.checks_skipped = diag.checks_skipped.saturating_add(skipped);
        diag.checks_unavailable = diag.checks_unavailable.saturating_add(unavailable);
        for f in &res.findings {
            diag.findings.push(super::PageFinding {
                rule_id: f.rule_id.clone(),
                dwarf_id: res.dwarf_id,
                severity: f.severity,
                confidence: f.confidence,
                title: f.title.clone(),
                summary: f.summary.clone(),
                remediation: f.remediation.clone(),
                evidence_refs: f.evidence_refs.clone(),
            });
        }
    }
    if let Some(total) = summary
        .analysis_totals
        .iter_mut()
        .find(|t| t.dwarf_id == res.dwarf_id)
    {
        total.checks_evaluated = total.checks_evaluated.saturating_add(passed + failed);
        total.checks_passed = total.checks_passed.saturating_add(passed);
        total.checks_failed = total.checks_failed.saturating_add(failed);
        total.checks_skipped = total.checks_skipped.saturating_add(skipped);
        total.checks_unavailable = total.checks_unavailable.saturating_add(unavailable);
        total.findings_count = total.findings_count.saturating_add(res.findings.len());
    } else {
        summary.analysis_totals.push(super::DwarfAnalysisTotal {
            dwarf_id: res.dwarf_id,
            checks_evaluated: passed + failed,
            checks_passed: passed,
            checks_failed: failed,
            checks_skipped: skipped,
            checks_unavailable: unavailable,
            findings_count: res.findings.len(),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::discovery::CrawlBudget;
    use crate::discovery::RobotsOutcome;
    use crate::domain::TargetPolicy;

    /// Crawls with only an observer, the common shape for scheduler tests.
    async fn crawl_concurrently(
        seed: AuditTarget,
        crawl_budget: CrawlBudget,
        exec_budget: ExecutionBudget,
        policy: TargetPolicy,
        observer: super::super::CrawlObserver<'_>,
    ) -> CrawlSummary {
        run_crawl(
            super::super::CrawlRequest::new(seed, crawl_budget, exec_budget, policy)
                .with_observer(observer),
        )
        .await
    }

    struct Fixture {
        addr: std::net::SocketAddr,
        max_concurrent: Arc<AtomicUsize>,
        requested_paths: Arc<std::sync::Mutex<Vec<String>>>,
    }

    async fn spawn_fixture() -> Fixture {
        spawn_fixture_with_robots(None).await
    }

    async fn spawn_fixture_with_robots(robots: Option<String>) -> Fixture {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let current = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let requested_paths = Arc::new(std::sync::Mutex::new(Vec::new()));

        let current_task = Arc::clone(&current);
        let max_task = Arc::clone(&max_concurrent);
        let paths_task = Arc::clone(&requested_paths);
        let robots = Arc::new(robots);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let current = Arc::clone(&current_task);
                let max_seen = Arc::clone(&max_task);
                let paths = Arc::clone(&paths_task);
                let robots = Arc::clone(&robots);
                tokio::spawn(async move {
                    let live = current.fetch_add(1, Ordering::SeqCst) + 1;
                    max_seen.fetch_max(live, Ordering::SeqCst);
                    let mut buffer = [0_u8; 2048];
                    let read = socket.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                    let path = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    if let Ok(mut seen) = paths.lock() {
                        seen.push(path.clone());
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let body = if path == "/" {
                        "<html><head><title>Seed</title>\
                         <link rel=\"stylesheet\" href=\"/shared.css\">\
                         <script src=\"/app.js\"></script></head><body>\
                         <a href=\"/a\">A</a><a href=\"/a\">A again</a>\
                         <a href=\"/b\">B</a><a href=\"/c\">C</a>\
                         <img src=\"/logo.png\" alt=\"Logo\"></body></html>"
                            .to_owned()
                    } else if path == "/a" {
                        // Deliberately references the same stylesheet as the seed page.
                        "<html><head><title>A</title>\
                         <link rel=\"stylesheet\" href=\"/shared.css\"></head>\
                         <body><a href=\"/\">Home</a></body></html>"
                            .to_owned()
                    } else if path == "/shared.css" {
                        "body { color: #111; }".to_owned()
                    } else if path == "/app.js" {
                        "window.__nzwFixture = true;".to_owned()
                    } else if path == "/logo.png" {
                        "not-really-a-png-but-eight-bytes".to_owned()
                    } else if path == "/sitemap.xml" {
                        String::new()
                    } else if path == "/robots.txt" {
                        robots.as_deref().unwrap_or_default().to_owned()
                    } else {
                        format!("<html><head><title>{path}</title></head><body>ok</body></html>")
                    };
                    let status = if body.is_empty() {
                        "404 Not Found"
                    } else {
                        "200 OK"
                    };
                    let content_type = if path.eq_ignore_ascii_case("/shared.css") {
                        "text/css"
                    } else if path.eq_ignore_ascii_case("/app.js") {
                        "application/javascript"
                    } else if path.eq_ignore_ascii_case("/logo.png") {
                        "image/png"
                    } else {
                        "text/html"
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: max-age=600\r\nETag: \"fixture\"\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                    current.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        Fixture {
            addr,
            max_concurrent,
            requested_paths,
        }
    }

    #[tokio::test]
    async fn concurrent_crawl_fetches_each_url_once_and_accounts_for_coverage() {
        let fixture = spawn_fixture().await;
        let seed = AuditTarget::parse(
            &format!("http://{}/", fixture.addr),
            TargetPolicy::AllowPrivate,
        )
        .unwrap();
        let summary = crawl_concurrently(
            seed,
            CrawlBudget {
                max_pages: 8,
                max_depth: 1,
                max_duration: Duration::from_secs(20),
            },
            ExecutionBudget {
                max_concurrency: 4,
                ..ExecutionBudget::default()
            },
            TargetPolicy::AllowPrivate,
            &|_event| {},
        )
        .await;

        let investigated = summary
            .pages
            .iter()
            .filter(|page| page.status == PageCrawlStatus::Investigated)
            .count();
        assert_eq!(investigated, 4, "seed plus three linked pages");
        assert_eq!(summary.coverage.discovered_urls, 4);
        assert_eq!(summary.coverage.analysed_urls, 4);
        assert_eq!(summary.coverage.failed_urls, 0);
        assert!(summary.coverage.complete);
        assert!(!summary.budget_exhausted);

        // `/a` is linked twice. Link extraction deduplicates within a page, so the repeated href
        // never reaches the frontier; the page count proves it was acquired once.
        assert_eq!(
            summary
                .pages
                .iter()
                .filter(|page| page.url.as_str().ends_with("/a"))
                .count(),
            1
        );

        // Deterministic ordering regardless of completion order.
        let urls: Vec<&str> = summary.pages.iter().map(|page| page.url.as_str()).collect();
        let mut sorted = urls.clone();
        sorted.sort_unstable();
        assert_eq!(urls, sorted);

        // Proof that acquisition overlapped rather than running strictly sequentially.
        let peak = fixture.max_concurrent.load(Ordering::SeqCst);
        assert!(
            peak >= 2,
            "expected concurrent acquisitions, observed peak {peak}"
        );
    }

    #[tokio::test]
    async fn unreadable_checkpoint_is_reported_not_treated_as_absent() {
        use std::sync::Mutex;

        let fixture = spawn_fixture().await;
        let seed = AuditTarget::parse(
            &format!("http://{}/", fixture.addr),
            TargetPolicy::AllowPrivate,
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!("nzw-corrupt-cp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = crate::evidence_store::EvidenceStore::open(&dir.join("evidence.db"))
            .await
            .unwrap();
        store
            .insert_corrupt_checkpoint_for_test(seed.as_str())
            .await
            .unwrap();

        let events = Mutex::new(Vec::new());
        let record = |event| {
            if let Ok(mut seen) = events.lock() {
                seen.push(event);
            }
        };
        let _ = run_crawl(
            super::super::CrawlRequest::new(
                seed,
                CrawlBudget {
                    max_pages: 1,
                    max_depth: 0,
                    max_duration: Duration::from_secs(20),
                },
                ExecutionBudget::default(),
                TargetPolicy::AllowPrivate,
            )
            .with_checkpoint(&store, None)
            .with_observer(&record),
        )
        .await;

        let observed = events.into_inner().unwrap_or_default();
        assert!(
            observed.iter().any(|event| matches!(
                event,
                super::super::CrawlProgressEvent::InternalError { message }
                    if message.contains("failed to load crawl checkpoint")
            )),
            "a corrupt checkpoint must surface as an InternalError event"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn progress_observer_reports_discovery_and_completion_while_crawling() {
        use std::sync::Mutex;

        let fixture = spawn_fixture().await;
        let seed = AuditTarget::parse(
            &format!("http://{}/", fixture.addr),
            TargetPolicy::AllowPrivate,
        )
        .unwrap();
        let events = Mutex::new(Vec::new());
        let summary = crawl_concurrently(
            seed,
            CrawlBudget {
                max_pages: 8,
                max_depth: 1,
                max_duration: Duration::from_secs(20),
            },
            ExecutionBudget {
                max_concurrency: 4,
                ..ExecutionBudget::default()
            },
            TargetPolicy::AllowPrivate,
            &|event| {
                if let Ok(mut seen) = events.lock() {
                    seen.push(event);
                }
            },
        )
        .await;

        let observed = events.into_inner().unwrap_or_default();
        let discovered = observed
            .iter()
            .filter(|event| matches!(event, super::super::CrawlProgressEvent::Discovered { .. }))
            .count();
        let completed: Vec<(usize, usize)> = observed
            .iter()
            .filter_map(|event| match event {
                super::super::CrawlProgressEvent::PageCompleted {
                    completed_pages,
                    analysed_pages,
                    ..
                } => Some((*completed_pages, *analysed_pages)),
                super::super::CrawlProgressEvent::Discovered { .. }
                | super::super::CrawlProgressEvent::InternalError { .. } => None,
            })
            .collect();

        assert_eq!(
            discovered, summary.coverage.discovered_urls,
            "every discovered URL is reported once"
        );
        assert_eq!(
            completed.len(),
            summary.pages.len(),
            "every page that reached a final status is reported"
        );
        assert_eq!(
            completed.iter().map(|(done, _)| *done).max(),
            Some(summary.pages.len()),
            "the last report accounts for the whole population"
        );
        assert!(
            completed.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "completed counts advance monotonically"
        );
    }

    #[tokio::test]
    async fn shared_resources_are_acquired_once_and_reported() {
        let fixture = spawn_fixture().await;
        let seed = AuditTarget::parse(
            &format!("http://{}/", fixture.addr),
            TargetPolicy::AllowPrivate,
        )
        .unwrap();
        let summary = crawl_concurrently(
            seed,
            CrawlBudget {
                max_pages: 8,
                max_depth: 1,
                max_duration: Duration::from_secs(20),
            },
            ExecutionBudget {
                max_concurrency: 4,
                ..ExecutionBudget::default()
            },
            TargetPolicy::AllowPrivate,
            &|_event| {},
        )
        .await;

        // Three distinct resources were referenced; `/shared.css` by two different pages.
        assert_eq!(summary.coverage.resources.discovered_resources, 3);
        assert_eq!(summary.coverage.resources.fetched_resources, 3);
        assert_eq!(summary.coverage.resources.failed_resources, 0);
        assert_eq!(summary.coverage.resources.skipped_resources, 0);
        assert_eq!(summary.resources.len(), 3);

        let css_requests = fixture
            .requested_paths
            .lock()
            .unwrap()
            .iter()
            .filter(|path| path.as_str() == "/shared.css")
            .count();
        assert_eq!(
            css_requests, 1,
            "a resource shared by two pages must be acquired once per crawl"
        );

        let css = summary
            .resources
            .iter()
            .find(|resource| resource.url.ends_with("/shared.css"))
            .expect("stylesheet observation");
        assert_eq!(css.kind, crate::discovery::ResourceKind::Stylesheet);
        assert_eq!(css.status, ResourceStatus::Fetched);
        assert_eq!(css.http_status, Some(200));
        assert_eq!(css.content_type.as_deref(), Some("text/css"));
        assert_eq!(css.byte_len, Some(21));
        assert_eq!(css.etag_present, Some(true));
        assert!(!css.truncated);

        // Observations are ordered by URL, so the report is stable across runs.
        let urls: Vec<&str> = summary
            .resources
            .iter()
            .map(|resource| resource.url.as_str())
            .collect();
        let mut sorted = urls.clone();
        sorted.sort_unstable();
        assert_eq!(urls, sorted);

        // The shared stylesheet is referenced from the seed and from `/a`, so the edge table must
        // record two dependents rather than one reference per acquisition.
        let dependents: Vec<&str> = summary
            .page_resources
            .iter()
            .filter(|edge| edge.resource_url.ends_with("/shared.css"))
            .map(|edge| edge.page_url.as_str())
            .collect();
        assert_eq!(dependents.len(), 2);
        assert!(dependents.iter().any(|page| page.ends_with("/a")));
    }

    #[tokio::test]
    async fn robots_disallow_prevents_acquisition_and_is_accounted_for() {
        let fixture =
            spawn_fixture_with_robots(Some("User-agent: *\nDisallow: /b\n".to_owned())).await;
        let target = |path: &str| {
            AuditTarget::parse(
                &format!("http://{}{path}", fixture.addr),
                TargetPolicy::AllowPrivate,
            )
            .unwrap()
        };
        let summary = crawl_concurrently(
            target("/"),
            CrawlBudget {
                max_pages: 8,
                max_depth: 1,
                max_duration: Duration::from_secs(20),
            },
            ExecutionBudget {
                max_concurrency: 4,
                ..ExecutionBudget::default()
            },
            TargetPolicy::AllowPrivate,
            &|_event| {},
        )
        .await;

        assert_eq!(summary.coverage.robots, RobotsOutcome::Observed);
        assert_eq!(summary.coverage.robots_blocked_urls, 1);
        assert_eq!(
            summary
                .pages
                .iter()
                .filter(|page| page.status == PageCrawlStatus::Investigated)
                .count(),
            3,
            "the seed and the two permitted links"
        );

        // The disallowed URL must never reach the origin.
        let requested = fixture.requested_paths.lock().unwrap().clone();
        assert!(
            !requested.iter().any(|path| path == "/b"),
            "robots-disallowed path was fetched: {requested:?}"
        );
    }

    #[tokio::test]
    async fn redirected_page_resolves_relative_links_against_final_url_and_deduplicates() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requested_paths = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let paths_clone = Arc::clone(&requested_paths);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let paths = Arc::clone(&paths_clone);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    paths.lock().unwrap().push(path.clone());

                    let response = match path.as_str() {
                        "/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><a href=\"/old\">old</a><a href=\"/old-two\">old2</a></body></html>".to_owned(),
                        "/old" | "/old-two" => "HTTP/1.1 301 Moved Permanently\r\nLocation: /new/dir/\r\nConnection: close\r\n\r\n".to_owned(),
                        "/new/dir/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><a href=\"rel-child\">child</a></body></html>".to_owned(),
                        "/new/dir/rel-child" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body>child page</body></html>".to_owned(),
                        _ => "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nnot found".to_owned(),
                    };
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let seed =
            AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
        let summary = crawl_concurrently(
            seed,
            CrawlBudget {
                max_pages: 10,
                max_depth: 3,
                max_duration: Duration::from_secs(10),
            },
            ExecutionBudget {
                max_concurrency: 2,
                ..ExecutionBudget::default()
            },
            TargetPolicy::AllowPrivate,
            &|_event| {},
        )
        .await;

        let paths = requested_paths.lock().unwrap().clone();
        assert!(
            paths.iter().any(|p| p == "/new/dir/rel-child"),
            "expected relative link to resolve against final_url /new/dir/, got paths: {paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p == "/rel-child"),
            "relative link resolved against pre-redirect URL /old instead of /new/dir/: {paths:?}"
        );
        let analysed_redirects = summary
            .page_diagnostics
            .iter()
            .filter(|d| {
                (d.url.ends_with("/old") || d.url.ends_with("/old-two"))
                    && (d.checks_failed > 0 || d.checks_passed > 0)
            })
            .count();
        assert_eq!(
            analysed_redirects, 1,
            "expected /new/dir/ to be analysed only once across /old and /old-two redirects"
        );
    }

    #[tokio::test]
    async fn bfs_layer_barrier_keeps_depths_deterministic_when_seed_is_slower_than_sitemap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();

                    if path == "/" {
                        tokio::time::sleep(Duration::from_millis(35)).await;
                    }

                    let response = match path.as_str() {
                        "/sitemap.xml" => format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nConnection: close\r\n\r\n<urlset><url><loc>http://{addr}/map</loc></url></urlset>"
                        ),
                        "/" | "/map" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><a href=\"/shared\">shared</a></body></html>".to_owned(),
                        "/shared" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><a href=\"/shared/leaf\">leaf</a></body></html>".to_owned(),
                        "/shared/leaf" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body>leaf</body></html>".to_owned(),
                        _ => "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nnot found".to_owned(),
                    };
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let seed =
            AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
        for _ in 0..3 {
            let summary = crawl_concurrently(
                seed.clone(),
                CrawlBudget {
                    max_pages: 10,
                    max_depth: 2,
                    max_duration: Duration::from_secs(10),
                },
                ExecutionBudget {
                    max_concurrency: 4,
                    ..ExecutionBudget::default()
                },
                TargetPolicy::AllowPrivate,
                &|_event| {},
            )
            .await;

            let shared = summary
                .pages
                .iter()
                .find(|p| p.url.as_str().ends_with("/shared"))
                .expect("/shared should be discovered");
            assert_eq!(
                shared.depth, 1,
                "seed must assign /shared depth 1 before depth-2 tasks run"
            );
            assert!(
                summary
                    .pages
                    .iter()
                    .any(|p| p.url.as_str().ends_with("/shared/leaf")),
                "/shared/leaf at depth 2 must always be discovered"
            );
        }
    }

    /// Scan must feed robots and sitemap evidence to the site-wide rules; before this was
    /// wired the evidence was parsed and then discarded, so these findings never appeared.
    #[tokio::test]
    async fn crawl_reports_ai_crawler_block_and_foreign_sitemap_entries() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    let body = match path.as_str() {
                        "/robots.txt" => "User-agent: GPTBot\nDisallow: /\n".to_owned(),
                        "/sitemap.xml" => format!(
                            "<urlset><url><loc>http://{addr}/</loc></url><url><loc>http://evil.example/x</loc></url></urlset>"
                        ),
                        "/" => "<html><body>home</body></html>".to_owned(),
                        _ => String::new(),
                    };
                    let status = if body.is_empty() {
                        "404 Not Found"
                    } else {
                        "200 OK"
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n{body}"
                    );
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let seed =
            AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
        let summary = crawl_concurrently(
            seed,
            CrawlBudget {
                max_pages: 5,
                max_depth: 2,
                max_duration: Duration::from_secs(10),
            },
            ExecutionBudget::default(),
            TargetPolicy::AllowPrivate,
            &|_event| {},
        )
        .await;

        let ids: Vec<&str> = summary
            .graph_results
            .iter()
            .flat_map(|r| r.findings.iter().map(|f| f.rule_id.0.as_str()))
            .collect();
        assert!(ids.contains(&"site.robots.ai_crawler_policy"), "{ids:?}");
        assert!(ids.contains(&"site.sitemap.hygiene"), "{ids:?}");
    }

    async fn spawn_cold_warm_test_server() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    let if_none_match = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("if-none-match:"))
                        .and_then(|l| l.split_once(':'))
                        .map(|(_, v)| v.trim().to_owned());

                    let (status, content_type, etag, body) = match path.as_str() {
                        "/" => (
                            "200 OK",
                            "text/html; charset=utf-8",
                            Some("\"home\""),
                            "<!doctype html><html><head><title>Home</title></head><body><a href=\"/page1\">P1</a></body></html>".to_owned(),
                        ),
                        "/page1" if if_none_match.as_deref() == Some("\"p1\"") => (
                            "304 Not Modified",
                            "text/html; charset=utf-8",
                            Some("\"p1\""),
                            String::new(),
                        ),
                        "/page1" => (
                            "200 OK",
                            "text/html; charset=utf-8",
                            Some("\"p1\""),
                            "<!doctype html><html><head><title>Page 1</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body><a href=\"/page2\">P2</a></body></html>".to_owned(),
                        ),
                        "/page2" if if_none_match.as_deref() == Some("\"p2\"") => (
                            "304 Not Modified",
                            "text/html; charset=utf-8",
                            Some("\"p2\""),
                            String::new(),
                        ),
                        "/page2" => (
                            "200 OK",
                            "text/html; charset=utf-8",
                            Some("\"p2\""),
                            "<!doctype html><html><head><title>Page 2</title></head><body>leaf</body></html>".to_owned(),
                        ),
                        "/app.css" => ("200 OK", "text/css", None, "body { color: #111; }".to_owned()),
                        _ => ("404 Not Found", "text/plain", None, String::new()),
                    };

                    let etag_line = etag.map_or_else(String::new, |tag| format!("ETag: {tag}\r\n"));
                    let headers = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{etag_line}Connection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(headers.as_bytes()).await;
                    if !body.is_empty() {
                        let _ = sock.write_all(body.as_bytes()).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        addr
    }

    #[tokio::test]
    async fn cold_and_warm_scans_rehydrate_links_resources_and_findings_on_304() {
        let addr = spawn_cold_warm_test_server().await;

        let seed =
            AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
        let crawl_budget = CrawlBudget {
            max_pages: 10,
            max_depth: 3,
            max_duration: Duration::from_secs(10),
        };
        let cold = crawl_concurrently(
            seed.clone(),
            crawl_budget,
            ExecutionBudget::default(),
            TargetPolicy::AllowPrivate,
            &|_event| {},
        )
        .await;
        assert_eq!(
            cold.pages.len(),
            3,
            "cold crawl should discover /, /page1, /page2"
        );
        assert_eq!(cold.coverage.reused_evidence_urls, 0);

        let mut known_validators = std::collections::BTreeMap::new();
        let mut prior_cache = std::collections::BTreeMap::new();
        for val in &cold.page_validators {
            known_validators.insert(
                val.url.clone(),
                crate::discovery::HttpValidators {
                    etag: val.etag.clone(),
                    last_modified: val.last_modified.clone(),
                },
            );
            if let Some(cached) = &val.cached_page {
                prior_cache.insert(val.url.clone(), cached.clone());
            }
        }

        let warm = run_crawl(
            super::super::CrawlRequest::new(
                seed,
                crawl_budget,
                ExecutionBudget::default(),
                TargetPolicy::AllowPrivate,
            )
            .with_cache(&known_validators, &prior_cache),
        )
        .await;

        assert_eq!(warm.coverage.reused_evidence_urls, 2);
        assert_eq!(warm.pages.len(), cold.pages.len());
        assert_eq!(warm.coverage.analysed_urls, cold.coverage.analysed_urls);
        assert_eq!(warm.page_resources, cold.page_resources);
        assert_eq!(warm.analysis_totals, cold.analysis_totals);
        assert_eq!(warm.systemic_issues.len(), cold.systemic_issues.len());
    }

    #[test]
    fn adaptive_strategy_triggers_on_spa_shell_and_extracts_rendered_links_and_resources() {
        let static_html = format!("<html><body><p>{}</p></body></html>", "word ".repeat(80));
        let static_obs = DocumentObservations::from_html(&static_html);
        assert!(!should_render_page(
            super::super::CrawlStrategy::Http,
            &static_obs,
            &static_html
        ));
        assert!(!should_render_page(
            super::super::CrawlStrategy::Adaptive,
            &static_obs,
            &static_html
        ));
        assert!(should_render_page(
            super::super::CrawlStrategy::Rendered,
            &static_obs,
            &static_html
        ));

        let spa_html =
            r#"<html><body><div id="root"></div><script src="/app.js"></script></body></html>"#;
        let spa_obs = DocumentObservations::from_html(spa_html);
        assert!(should_render_page(
            super::super::CrawlStrategy::Adaptive,
            &spa_obs,
            spa_html
        ));

        let base = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
        let browser = crate::domain::BrowserEvidence {
            interactive_inventory: Some(
                serde_json::from_value(serde_json::json!({
                    "elements": [
                        {
                            "node": 1,
                            "identity": { "path": null, "id": { "status": "absent" } },
                            "tag": "a",
                            "target_link": { "href_origin": "https://example.org", "href_path": "/dashboard", "same_origin": true, "fragment_only": false },
                            "safety_class": "read_only_ui_toggle",
                            "functional_kind": "navigation_menu"
                        },
                        {
                            "node": 2,
                            "identity": { "path": null, "id": { "status": "absent" } },
                            "tag": "a",
                            "target_link": { "href_origin": "https://other.example", "href_path": "/out", "same_origin": false, "fragment_only": false },
                            "safety_class": "read_only_ui_toggle",
                            "functional_kind": "navigation_menu"
                        }
                    ],
                    "limits": { "max_elements": 256, "discovered_elements": 2, "elements_truncated": false }
                }))
                .expect("valid inventory JSON"),
            ),
            resources: vec![crate::domain::ResourceTimingObs {
                url: "https://example.org/chunk-lazy.js".to_owned(),
                resource_type: "script".to_owned(),
                ..crate::domain::ResourceTimingObs::default()
            }],
            ..crate::domain::BrowserEvidence::default()
        };

        let links = extract_rendered_same_origin_links(&base, &browser, TargetPolicy::PublicOnly);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].as_str(), "https://example.org/dashboard");

        let res = extract_rendered_resources(&base, &browser, TargetPolicy::PublicOnly);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].url.as_str(), "https://example.org/chunk-lazy.js");
        assert_eq!(res[0].kind, super::super::ResourceKind::Script);
    }

    #[test]
    fn cache_fingerprint_tracks_config_and_browser_freshness_is_independent() {
        let fp_http = super::super::compute_cache_fingerprint(
            TargetPolicy::PublicOnly,
            super::super::CrawlStrategy::Http,
            2,
        );
        let fp_rendered = super::super::compute_cache_fingerprint(
            TargetPolicy::PublicOnly,
            super::super::CrawlStrategy::Rendered,
            2,
        );
        let fp_depth = super::super::compute_cache_fingerprint(
            TargetPolicy::PublicOnly,
            super::super::CrawlStrategy::Http,
            3,
        );
        assert_ne!(fp_http, fp_rendered);
        assert_ne!(fp_http, fp_depth);

        let mut cached = super::super::CachedPageEvidence {
            rules_version: super::super::CACHE_RULES_VERSION,
            config_fingerprint: fp_http,
            browser_captured_at_unix_secs: None,
            page_type: PageType::Article,
            links: Vec::new(),
            resources: Vec::new(),
            external_resources: 0,
            graph_input: None,
            report: None,
            http_status: Some(200),
            external_links: Vec::new(),
        };
        assert!(!super::super::has_fresh_browser_evidence(
            &cached, 3600, 10_000
        ));
        cached.browser_captured_at_unix_secs = Some(9_000);
        assert!(super::super::has_fresh_browser_evidence(
            &cached, 3600, 10_000
        ));
        assert!(!super::super::has_fresh_browser_evidence(
            &cached, 3600, 20_000
        ));
    }
}
