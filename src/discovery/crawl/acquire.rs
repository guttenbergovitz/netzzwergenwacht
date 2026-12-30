//! Page and resource acquisition tasks run by the crawl scheduler.

use super::super::frontier::CrawlFrontier;
use super::super::frontier::FrontierEntry;
use super::super::resources::{self, ResourceObservation, ResourceRef, ResourceStatus};
use super::super::{
    CachedPageEvidence, CrawlStrategy, HttpValidators, Origin, PageValidator, ResourceKind,
};
use super::super::{
    PageCrawlStatus, PageType, build_captured_graph_input, classify_page,
    discover_same_origin_links, prioritise_representative_urls, unreachable_graph_input,
};
use super::super::{discover_external_links, is_canonical_origin_alias};
use crate::analysis::AuditReport;
use crate::analysis::document::DocumentObservations;
use crate::analysis::graph::GraphPageInput;
use crate::collection;
use crate::domain::{AuditTarget, CollectorOutcome, ExecutionBudget, TargetPolicy};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use url::Url;

/// Budget the browser path must leave untouched, so the pages the source crawl already
/// found can still be fetched. Rendering is enrichment of a page the crawl holds; a
/// hanging browser may cost the rendered evidence of that page only, never the pages
/// waiting behind it. Rendering is also not attempted below this remaining budget.
const RENDER_FLOOR: Duration = Duration::from_secs(5);

/// The most one page's browser session may hold, however much of the crawl budget
/// remains.
const MAX_BROWSER_BUDGET: Duration = Duration::from_secs(20);

/// The longest browser session one page may hold: the crawl budget minus the reserve
/// the source pages still need, capped at [`MAX_BROWSER_BUDGET`].
fn browser_budget(remaining: Duration) -> Duration {
    remaining
        .saturating_sub(RENDER_FLOOR)
        .min(MAX_BROWSER_BUDGET)
}

/// Everything one acquisition contributes to the crawl result.
pub(super) struct PageOutcome {
    pub(super) target: AuditTarget,
    pub(super) final_target: Option<AuditTarget>,
    pub(super) depth: usize,
    pub(super) status: PageCrawlStatus,
    pub(super) page_type: PageType,
    pub(super) links: Vec<AuditTarget>,
    pub(super) graph_input: Option<GraphPageInput>,
    pub(super) report: Option<std::sync::Arc<AuditReport>>,
    /// HTTP status observed for the page, absent when no response was received.
    pub(super) http_status: Option<u16>,
    /// Same-origin subresources referenced by the captured document.
    pub(super) resources: Vec<ResourceRef>,
    /// Cross-origin subresource references observed but not acquired.
    pub(super) external_resources: usize,
    /// Unique external `http(s)` `<a href>` links discovered on this page.
    pub(super) external_links: Vec<String>,
    /// Unix timestamp when browser runtime evidence was captured for this page.
    pub(super) browser_captured_at_unix_secs: Option<u64>,
    /// HTTP cache validator (`ETag` / `Last-Modified`) observed for this page.
    pub(super) validator: Option<PageValidator>,
}

/// Crawl-wide acquisition settings shared by every page task.
#[derive(Clone)]
pub(super) struct PageSchedule {
    pub(super) exec_budget: ExecutionBudget,
    pub(super) policy: TargetPolicy,
    pub(super) max_depth: usize,
    pub(super) strategy: CrawlStrategy,
    pub(super) soft_404_baseline: Option<Arc<crate::analysis::network::Soft404Baseline>>,
}

pub(super) fn origin_key(target: &AuditTarget) -> String {
    Url::parse(target.as_str())
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default()
}

pub(super) fn has_capacity(
    entry: &FrontierEntry,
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
pub(super) fn take_spawnable(
    frontier: &mut CrawlFrontier,
    pending: &mut Vec<FrontierEntry>,
    in_flight: &HashMap<String, usize>,
    per_origin: usize,
) -> Option<FrontierEntry> {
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

pub(super) type PriorValidatorCache = (HttpValidators, CachedPageEvidence);

/// What a crawl knows about a page from an earlier run.
pub(super) enum PriorPage {
    /// Validators and cached evidence handed to the crawl directly.
    Cached(Box<PriorValidatorCache>),
    /// Validators only; the cached evidence is read from the store when the page is acquired,
    /// so a warm scan does not hold every cached page in memory at once.
    Stored(HttpValidators, CacheLookup),
}

/// Where to read one page's cached evidence from.
pub(super) struct CacheLookup {
    pub(super) store: crate::evidence_store::EvidenceStore,
    pub(super) application: String,
}

impl PriorPage {
    /// Resolves to validators and cached evidence, or `None` when nothing usable is stored.
    /// A store failure only costs the cache: the page is then fetched in full.
    async fn resolve(self, url: &str, within: std::time::Duration) -> Option<PriorValidatorCache> {
        match self {
            Self::Cached(prior) => Some(*prior),
            Self::Stored(validators, lookup) => {
                let read = tokio::time::timeout(
                    within,
                    lookup.store.cached_page(&lookup.application, url),
                )
                .await;
                match read {
                    Ok(Ok(Some(cached))) => Some((validators, cached)),
                    Ok(Ok(None)) => None,
                    Ok(Err(error)) => {
                        tracing::warn!(%error, url, "cached page unreadable; fetching in full");
                        None
                    }
                    Err(_elapsed) => None,
                }
            }
        }
    }
}

pub(super) fn rehydrate_page_outcome(
    target: AuditTarget,
    depth: usize,
    etag: Option<String>,
    last_modified: Option<String>,
    cached: CachedPageEvidence,
) -> PageOutcome {
    let url = target.as_str().to_owned();
    let links = cached
        .links
        .into_iter()
        .filter(|link| super::in_crawl_scope(&target, link))
        .collect();
    let resources = cached
        .resources
        .into_iter()
        .filter(|res| super::in_crawl_scope(&target, &res.url))
        .collect();
    PageOutcome {
        final_target: Some(target.clone()),
        target,
        depth,
        status: PageCrawlStatus::ReusedEvidence,
        page_type: cached.page_type,
        links,
        graph_input: cached.graph_input,
        report: cached.report,
        http_status: cached.http_status.or(Some(304)),
        resources,
        external_resources: cached.external_resources,
        external_links: cached.external_links,
        browser_captured_at_unix_secs: cached.browser_captured_at_unix_secs,
        validator: Some(PageValidator {
            url,
            etag,
            last_modified,
            cached_page: None,
            preencoded_cached_page_json: None,
            preserve_cached_page: true,
        }),
    }
}

/// Whether a cached page was produced under the same rules and settings as this crawl, and,
/// when the strategy needs browser evidence, whether that evidence is still fresh.
fn cached_page_fits(cached: &CachedPageEvidence, schedule: &PageSchedule) -> bool {
    let expected_fp = super::super::compute_cache_fingerprint(
        schedule.policy,
        schedule.strategy,
        schedule.max_depth,
        schedule.exec_budget.max_response_bytes,
    );
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    cached.rules_version == super::super::CACHE_RULES_VERSION
        && cached.config_fingerprint == expected_fp
        && ((schedule.strategy != CrawlStrategy::Rendered
            && !(schedule.strategy == CrawlStrategy::Adaptive
                && cached.browser_captured_at_unix_secs.is_some()))
            || super::super::has_fresh_browser_evidence(
                cached,
                super::super::DEFAULT_BROWSER_FRESHNESS_SECS,
                now_unix_secs,
            ))
}

/// Acquires one page and prepares everything derived from it.
pub(super) async fn acquire_page(
    target: AuditTarget,
    depth: usize,
    remaining: std::time::Duration,
    schedule: PageSchedule,
    in_sitemap: bool,
    cache: Arc<collection::CrawlHttpCache>,
    prior: Option<PriorPage>,
) -> PageOutcome {
    let exec_budget = schedule.exec_budget;
    let policy = schedule.policy;
    // `CrawlRun::drive` aborts in-flight page tasks at `crawl_deadline`.
    // Drive the per-page acquisition from `http_timeout` so a slow seed cancelled
    // by the audit deadline is recorded as `SkippedBudget` rather than racing into
    // `Unreachable`.
    let per_page_budget = ExecutionBudget {
        audit_timeout: exec_budget.http_timeout,
        ..exec_budget
    };
    let prior = match prior {
        Some(prior) if depth > 0 => prior.resolve(target.as_str(), remaining).await,
        _ => None,
    };
    if depth > 0
        && let Some((
            HttpValidators {
                etag,
                last_modified,
            },
            cached,
        )) = prior
        && (etag.is_some() || last_modified.is_some())
        && cached_page_fits(&cached, &schedule)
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
    let final_in_scope = match &snapshot.http {
        CollectorOutcome::Captured { data } => AuditTarget::parse(&data.final_url, policy)
            .is_ok_and(|resolved| super::in_crawl_scope(&target, &resolved)),
        _ => false,
    };
    let should_render = final_in_scope
        && match &snapshot.http {
            CollectorOutcome::Captured { data } => {
                let obs = DocumentObservations::from_html(&data.body_text);
                should_render_page(schedule.strategy, &obs, &data.body_text)
            }
            _ => false,
        };
    if should_render && remaining > RENDER_FLOOR {
        let render_target = match &snapshot.http {
            CollectorOutcome::Captured { data } => {
                AuditTarget::parse(&data.final_url, policy).unwrap_or_else(|_| target.clone())
            }
            _ => target.clone(),
        };
        snapshot.browser = crate::adapters::browser::run_browser_with_policy(
            &render_target,
            browser_budget(remaining),
            policy,
        )
        .await;
    }
    let mut outcome = outcome_from_snapshot(target, depth, in_sitemap, &schedule, &snapshot);
    if final_in_scope
        && let CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } =
            &snapshot.browser
    {
        merge_rendered_discoveries(&mut outcome, data, policy);
    }
    outcome
}

fn merge_rendered_discoveries(
    outcome: &mut PageOutcome,
    data: &crate::domain::BrowserEvidence,
    policy: TargetPolicy,
) {
    outcome.browser_captured_at_unix_secs = Some(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    );
    let base = outcome.final_target.as_ref().unwrap_or(&outcome.target);
    let mut seen_links: HashSet<String> = outcome
        .links
        .iter()
        .map(|l| l.as_str().to_owned())
        .collect();
    for link in extract_rendered_same_origin_links(base, data, policy) {
        if super::in_crawl_scope(&outcome.target, &link)
            && seen_links.insert(link.as_str().to_owned())
        {
            outcome.links.push(link);
        }
    }
    let mut seen_res: HashSet<String> = outcome
        .resources
        .iter()
        .map(|r| r.url.as_str().to_owned())
        .collect();
    for res in extract_rendered_resources(base, data, policy) {
        if super::in_crawl_scope(&outcome.target, &res.url)
            && seen_res.insert(res.url.as_str().to_owned())
        {
            outcome.resources.push(res);
        }
    }
}

pub(super) fn should_render_page(
    strategy: CrawlStrategy,
    obs: &DocumentObservations,
    body_text: &str,
) -> bool {
    match strategy {
        CrawlStrategy::Http => false,
        CrawlStrategy::Rendered => true,
        CrawlStrategy::Adaptive => {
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

pub(super) fn extract_rendered_same_origin_links(
    base: &AuditTarget,
    browser: &crate::domain::BrowserEvidence,
    policy: TargetPolicy,
) -> Vec<AuditTarget> {
    let Some(inventory) = &browser.interactive_inventory else {
        return Vec::new();
    };
    let base_origin = Origin::from_target(base);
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
        if Origin::from_target(&parsed) != base_origin {
            continue;
        }
        if seen.insert(parsed.as_str().to_owned()) {
            out.push(parsed);
        }
    }
    out
}

pub(super) fn extract_rendered_resources(
    base: &AuditTarget,
    browser: &crate::domain::BrowserEvidence,
    policy: TargetPolicy,
) -> Vec<ResourceRef> {
    let base_origin = Origin::from_target(base);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for res in &browser.resources {
        let kind = match res.resource_type.to_ascii_lowercase().as_str() {
            "script" => ResourceKind::Script,
            "stylesheet" => ResourceKind::Stylesheet,
            "image" | "img" => ResourceKind::Image,
            "font" => ResourceKind::Font,
            _ => continue,
        };
        let Ok(mut parsed) = Url::parse(&res.url) else {
            continue;
        };
        parsed.set_fragment(None);
        let Ok(target) = AuditTarget::parse(parsed.as_str(), policy) else {
            continue;
        };
        if Origin::from_target(&target) != base_origin {
            continue;
        }
        if seen.insert(target.as_str().to_owned()) {
            out.push(ResourceRef { url: target, kind });
        }
    }
    out
}

fn outcome_status_code(outcome: &CollectorOutcome<crate::domain::HttpEvidence>) -> Option<u16> {
    match outcome {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => {
            Some(data.status_code)
        }
        CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. }
        | CollectorOutcome::Skipped { .. } => None,
    }
}

pub(super) fn outcome_from_snapshot(
    target: AuditTarget,
    depth: usize,
    in_sitemap: bool,
    schedule: &PageSchedule,
    snapshot: &crate::domain::EvidenceSnapshot,
) -> PageOutcome {
    let max_depth = schedule.max_depth;
    let policy = schedule.policy;
    let soft_404_baseline = schedule.soft_404_baseline.as_deref();
    let http_status = outcome_status_code(&snapshot.http);
    let validator = extract_page_validator(snapshot);

    match &snapshot.http {
        CollectorOutcome::Captured { data } => {
            let effective_target =
                AuditTarget::parse(&data.final_url, policy).unwrap_or_else(|_| target.clone());
            let same_origin_as_requested = Origin::from_target(&effective_target)
                == Origin::from_target(&target)
                || (depth == 0 && is_canonical_origin_alias(&target, &effective_target));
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
            let (resources, external_resources) = if same_origin_as_requested {
                resources::discover_page_resources(&effective_target, &observations, policy)
            } else {
                (Vec::new(), 0)
            };
            let external_links = discover_external_links(&effective_target, &observations);
            PageOutcome {
                target,
                final_target: Some(effective_target),
                depth,
                status: PageCrawlStatus::Investigated,
                page_type,
                links,
                graph_input: Some(graph_input),
                report: Some(std::sync::Arc::new(analyse_for_crawl(
                    snapshot,
                    soft_404_baseline,
                ))),
                http_status,
                resources,
                external_resources,
                external_links,
                browser_captured_at_unix_secs: None,
                validator,
            }
        }
        CollectorOutcome::Partial { data, .. } => {
            let effective_target =
                AuditTarget::parse(&data.final_url, policy).unwrap_or_else(|_| target.clone());
            let observations = DocumentObservations::from_html(&data.body_text);
            let page_type = classify_page(&effective_target, &observations);
            let graph =
                build_captured_graph_input(&target, data, &observations, depth, in_sitemap, policy);
            PageOutcome {
                target,
                final_target: Some(effective_target),
                depth,
                status: PageCrawlStatus::PartiallyInvestigated,
                page_type,
                links: Vec::new(),
                graph_input: Some(graph),
                report: Some(std::sync::Arc::new(analyse_for_crawl(
                    snapshot,
                    soft_404_baseline,
                ))),
                http_status,
                resources: Vec::new(),
                external_resources: 0,
                external_links: Vec::new(),
                browser_captured_at_unix_secs: None,
                validator,
            }
        }
        CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. }
        | CollectorOutcome::Skipped { .. } => PageOutcome {
            target: target.clone(),
            final_target: None,
            depth,
            status: PageCrawlStatus::Unreachable,
            page_type: PageType::Unknown,
            links: Vec::new(),
            graph_input: Some(unreachable_graph_input(&target, depth, in_sitemap)),
            report: None,
            http_status,
            resources: Vec::new(),
            external_resources: 0,
            external_links: Vec::new(),
            browser_captured_at_unix_secs: None,
            validator,
        },
    }
}

/// Analyses one page and returns the report the crawl keeps.
///
/// The crawl only ever reads the analysers of a page report (diagnostics, systemic clusters,
/// totals, the warm-scan cache), so the HTML body is dropped once analysis has run: it was the
/// largest part of every kept report, and with it a 2,000-page crawl of 50 KiB pages held about
/// 1 GiB in memory. Evidence excerpts are already attached to the findings. `body_bytes` and
/// `body_truncated` still describe the response; `body_text` is empty because it was not kept.
fn analyse_for_crawl(
    snapshot: &crate::domain::EvidenceSnapshot,
    soft_404_baseline: Option<&crate::analysis::network::Soft404Baseline>,
) -> AuditReport {
    let mut report = crate::analysis::run_all_with_soft_404_baseline(snapshot, soft_404_baseline);
    if let CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } =
        &mut report.http
    {
        data.body_text = String::new();
    }
    report
}

/// Maximum bytes read from any single subresource during reconnaissance.
pub(super) const RESOURCE_BYTE_CAP: usize = 2 * 1024 * 1024;

/// Acquires one discovered resource under the crawl's budget and policy.
pub(super) async fn acquire_resource(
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
        ResourceKind::Stylesheet => fetch.body_sample.as_deref().map_or_default(|sample| {
            resources::discover_css_dependencies(&reference.url, sample, policy)
        }),
        ResourceKind::Script => fetch.body_sample.as_deref().map_or_default(|sample| {
            resources::discover_js_dependencies(&reference.url, sample, policy)
        }),
        _ => Vec::new(),
    };
    let mut content_signals = fetch.body_sample.as_deref().map(|sample| {
        resources::inspect_text_resource(
            reference.kind,
            fetch.byte_len.unwrap_or(0),
            sample,
            fetch.body_sample_complete,
        )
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
pub(super) async fn acquire_resources(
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

pub(super) fn extract_page_validator(
    snapshot: &crate::domain::EvidenceSnapshot,
) -> Option<PageValidator> {
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) =
        &snapshot.http
    else {
        return None;
    };
    let etag = data.first_header_value("etag").map(str::to_owned);
    let last_modified = data.first_header_value("last-modified").map(str::to_owned);
    (etag.is_some() || last_modified.is_some()).then(|| PageValidator {
        url: data.final_url.clone(),
        etag,
        last_modified,
        cached_page: None,
        preencoded_cached_page_json: None,
        preserve_cached_page: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_browser_never_holds_the_reserve_the_source_pages_need() {
        assert_eq!(
            browser_budget(Duration::from_secs(10)),
            Duration::from_secs(5),
            "a hanging browser burns half the ten-second deadline, leaving five seconds for the queued pages"
        );
        assert_eq!(
            browser_budget(Duration::from_secs(25)),
            Duration::from_secs(20),
            "a generous budget still caps one page's browser session"
        );
        assert_eq!(
            browser_budget(Duration::from_secs(60)),
            Duration::from_secs(20)
        );
        assert_eq!(
            browser_budget(Duration::from_secs(3)),
            Duration::ZERO,
            "below the render floor nothing is held back and nothing is spent"
        );
        assert_eq!(
            browser_budget(RENDER_FLOOR),
            Duration::ZERO,
            "exactly at the floor there is nothing left for the browser"
        );
    }
}
