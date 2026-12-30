//! Concurrent, bounded application crawl.
//!
//! Acquisition is scheduled rather than looped: a bounded number of worker tasks consume from a
//! deduplicating frontier, and every task obeys the caller's [`ExecutionBudget`] and
//! [`TargetPolicy`]. The scheduling contract is recorded in ADR 0027.

mod acquire;
mod sampling;

use super::frontier::{CrawlFrontier, DiscoverySource, EnqueueOutcome};
use super::resources::{self, ResourceCoverage, ResourceObservation, ResourceRef, ResourceStatus};
use super::robots;
use super::{CrawlBudget, CrawlCoverage, CrawlSummary, DiscoveredPage, PageCrawlStatus, PageType};
use crate::analysis::graph::{ApplicationGraph, GraphPageInput};
use crate::collection;
use crate::domain::{AuditTarget, ExecutionBudget, TargetPolicy};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;
use tokio::task::JoinSet;

use self::acquire::{
    CacheLookup, PageOutcome, PageSchedule, PriorPage, acquire_page, acquire_resources, origin_key,
    take_spawnable,
};
pub use self::sampling::{
    BrowserSamplePlan, BrowserSampleSelection, BrowserSamplingReport, CaptureSessionIdentity,
    ConsentContext, DiagnosticProfile, ProfileBudget, SampleOrigin, sample_browser_on_crawl,
    select_browser_sample_plan,
};

/// Maximum pages buffered in memory before committing a staging batch and checkpoint
/// (`netzzwergenwacht-wi8`, `netzzwergenwacht-1hn`).
const STAGE_BATCH_SIZE: usize = 64;

/// Maximum age (seconds) of staged crawl pages eligible for recovery reuse, matching the
/// default 24-hour warm-cache TTL so resumed scans never claim freshness on stale evidence.
const STAGED_PAGE_TTL_SECS: i64 = 86_400;

/// Upper bound on concurrent acquisitions against one host.
///
/// The global limit still applies. This bound exists so that a single-origin audit stays polite
/// even when the global budget allows more workers.
const MAX_PER_ORIGIN: usize = 4;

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
    cancel: crate::cancellation::CancellationSignal,
    store: Option<&'a crate::evidence_store::EvidenceStore>,
    started: Instant,
    crawl_deadline: tokio::time::Instant,
    /// Last moment any crawl work, including checkpoint I/O after acquisition stopped, may run.
    /// It is the later of the crawl deadline and the execution budget's audit timeout.
    hard_deadline: tokio::time::Instant,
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
    /// Per-specialist totals accumulated incrementally as pages complete so full
    /// `AuditReport`s can be dropped immediately (`netzzwergenwacht-1mo`).
    analysis_totals: std::collections::BTreeMap<crate::brigade::DwarfId, super::DwarfAnalysisTotal>,
    page_diagnostics: Vec<super::PageDiagnostics>,
    page_validators: Vec<super::PageValidator>,
    staged_run_id: String,
    stage_buffer: Vec<crate::evidence_store::StagedCrawlPage>,
    restored_staged: usize,
    recovery_errors: Vec<String>,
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
    /// Set when the caller's cancellation signal fired; stops scheduling like a deadline does.
    cancelled_by_request: bool,
    aborted_in_flight: Vec<super::frontier::FrontierEntry>,
    /// Origin-level random-URL soft-404 baseline collected once before page analysis.
    soft_404_baseline: Option<Arc<crate::analysis::network::Soft404Baseline>>,
}

/// Frontier capacity for a crawl of at most `max_pages` pages.
///
/// A rejected discovery is lost: on a site where each page is linked once, nothing offers it
/// again. The bound therefore leaves room for four times the page budget, so a crawl can always
/// fill its budget, and caps memory at 262,144 queued URLs (tens of MiB). The former cap of 4,096
/// stopped a wide 10,000-page crawl at about 5,100 pages (`docs/evaluation/crawl-scale.md`).
pub(super) fn frontier_bound(max_pages: usize) -> usize {
    max_pages.saturating_mul(4).clamp(32, 262_144)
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
            cancel,
        } = request;
        let (store, run_id) = match checkpoint {
            Some((evidence_store, run_id)) => (Some(evidence_store), run_id),
            None => (None, None),
        };
        let staged_run_id =
            run_id.map_or_else(|| crate::scan_report::scan_run_id(&seed), str::to_owned);
        let started = Instant::now();
        let global_limit = exec_budget.max_concurrency.max(1);
        let queue_bound = frontier_bound(crawl_budget.max_pages);
        Self {
            seed,
            crawl_budget,
            exec_budget,
            policy,
            strategy,
            known_validators,
            prior_cache,
            observer,
            cancel,
            store,
            started,
            crawl_deadline: tokio::time::Instant::from_std(started) + crawl_budget.max_duration,
            hard_deadline: tokio::time::Instant::from_std(started)
                + crawl_budget.max_duration.max(exec_budget.audit_timeout),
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
            analysis_totals: std::collections::BTreeMap::new(),
            page_diagnostics: Vec::new(),
            page_validators: Vec::new(),
            staged_run_id,
            stage_buffer: Vec::new(),
            restored_staged: 0,
            recovery_errors: Vec::new(),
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
            cancelled_by_request: false,
            aborted_in_flight: Vec::new(),
            soft_404_baseline: None,
        }
    }

    /// Re-queues work saved by an interrupted crawl of the same seed.
    async fn restore_checkpoint(&mut self) {
        // An unreadable checkpoint must be visible: silently treating it as "no checkpoint"
        // would present a cold restart as if nothing had ever been saved.
        let restored_checkpoint = match self.store {
            Some(evidence_store) => {
                let load = tokio::time::timeout_at(
                    self.hard_deadline,
                    evidence_store.load_checkpoint(self.seed.as_str()),
                )
                .await
                .unwrap_or(Err(crate::evidence_store::StoreError::TimedOut));
                match load {
                    Ok(checkpoint) => checkpoint,
                    Err(error) => {
                        tracing::warn!(%error, self.seed = self.seed.as_str(), "crawl checkpoint unreadable; starting cold");
                        let message =
                            format!("failed to load crawl checkpoint; starting cold: {error}");
                        (self.observer)(super::CrawlProgressEvent::InternalError {
                            message: message.clone(),
                        });
                        self.recovery_errors.push(message);
                        None
                    }
                }
            }
            None => None,
        };
        if let Some(checkpoint) = restored_checkpoint {
            self.staged_run_id.clone_from(&checkpoint.run_id);
            if let Some(evidence_store) = self.store {
                self.restore_staged_pages(evidence_store, &checkpoint.run_id)
                    .await;
            }
            // Restored URLs not present in `staged_crawl_pages` remain eligible for acquisition
            // (ADR 0039 safety-first reacquisition).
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
                if depth > self.crawl_budget.max_depth {
                    continue;
                }
                if let Ok(target) = AuditTarget::parse(raw_url, self.policy)
                    && in_crawl_scope(&self.seed, &target)
                {
                    let _ = self.frontier.enqueue(target, depth, source);
                }
            }
            for entry in checkpoint.in_flight_entries {
                if entry.depth > self.crawl_budget.max_depth {
                    continue;
                }
                if let Ok(target) = AuditTarget::parse(&entry.url, self.policy)
                    && in_crawl_scope(&self.seed, &target)
                {
                    let _ = self.frontier.enqueue(target, entry.depth, entry.source);
                }
            }
        }
    }

    /// Checks freshness, completeness, scope, rules version, fingerprint and final-URL
    /// uniqueness before admitting a staged page back into crawl state.
    fn validate_staged_page(
        &self,
        staged: &crate::evidence_store::StagedCrawlPage,
        expected_fp: u64,
        now_unix_secs: i64,
    ) -> Option<(AuditTarget, super::CachedPageEvidence)> {
        if staged.recorded_at_unix_secs <= 0
            || now_unix_secs.saturating_sub(staged.recorded_at_unix_secs) > STAGED_PAGE_TTL_SECS
            || staged.status == PageCrawlStatus::PartiallyInvestigated
        {
            return None;
        }
        let target = AuditTarget::parse(&staged.url, self.policy).ok()?;
        if !in_crawl_scope(&self.seed, &target) || self.seen_final_urls.contains(target.as_str()) {
            return None;
        }
        let cached = crate::evidence_store::parse_cached_page_for_application(
            self.seed.as_str(),
            &staged.cached_page_json,
        )?;
        if cached.rules_version != super::CACHE_RULES_VERSION
            || cached.config_fingerprint != expected_fp
            || cached.report.is_none()
        {
            return None;
        }
        Some((target, cached))
    }

    /// Reconstructs completed pages from `staged_crawl_pages` for `(seed, run_id)` so a
    /// resumed crawl skips re-fetching them (`netzzwergenwacht-wi8`).
    async fn restore_staged_pages(
        &mut self,
        evidence_store: &crate::evidence_store::EvidenceStore,
        run_id: &str,
    ) {
        let loaded = tokio::time::timeout_at(
            self.hard_deadline,
            evidence_store.load_staged_pages(self.seed.as_str(), run_id),
        )
        .await
        .unwrap_or(Err(crate::evidence_store::StoreError::TimedOut));
        let staged_pages = match loaded {
            Ok(pages) => pages,
            Err(error) => {
                self.record_recovery_error(format!(
                    "failed to load staged crawl pages; reacquiring: {error}"
                ));
                return;
            }
        };
        let expected_fp = super::compute_cache_fingerprint(
            self.policy,
            self.strategy,
            self.crawl_budget.max_depth,
            self.exec_budget.max_response_bytes,
        );
        let now_unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        for staged in staged_pages {
            if self.pages.len() >= self.crawl_budget.max_pages {
                break;
            }
            let Some((target, cached)) =
                self.validate_staged_page(&staged, expected_fp, now_unix_secs)
            else {
                continue;
            };
            self.frontier.mark_seen(&target);
            self.frontier.mark_completed(target.as_str());
            self.seen_final_urls.insert(target.as_str().to_owned());
            self.queue_links(cached.links, staged.depth + 1);
            self.queue_resources(&target, cached.resources);
            self.external_resources = self
                .external_resources
                .saturating_add(cached.external_resources);
            if let Some(input) = cached.graph_input {
                self.graph_inputs.push(input);
            }
            let mut diag = super::PageDiagnostics::from_report(
                target.as_str(),
                staged.http_status,
                staged.page_type,
                PageCrawlStatus::ReusedEvidence,
                cached.report.as_deref(),
            );
            diag.external_links = cached.external_links;
            self.page_diagnostics.push(diag);
            if let Some(report) = cached.report {
                for analyser in &report.analysers {
                    super::accumulate_analyser_totals(&mut self.analysis_totals, analyser);
                }
            }
            if staged.etag.is_some() || staged.last_modified.is_some() {
                self.page_validators.push(super::PageValidator {
                    url: staged.url,
                    etag: staged.etag,
                    last_modified: staged.last_modified,
                    cached_page: None,
                    preencoded_cached_page_json: Some(staged.cached_page_json),
                    preserve_cached_page: false,
                });
            }
            self.pages.push(DiscoveredPage {
                url: target,
                page_type: staged.page_type,
                depth: staged.depth,
                status: PageCrawlStatus::ReusedEvidence,
            });
            self.analysed_pages = self.analysed_pages.saturating_add(1);
            self.restored_staged = self.restored_staged.saturating_add(1);
        }
    }

    /// Consults the exclusion file, queues the seed and any sitemap URLs.
    ///
    /// Robots and sitemap retrieval share the crawl deadline. A failed or timed-out retrieval is
    /// recorded as such rather than read as "everything is allowed".
    async fn prepare(&mut self) {
        // The exclusion file is consulted once per crawl, before any page is fetched. A failure to
        // retrieve it is recorded rather than assumed to mean "everything is allowed".
        let cancel = self.cancel.clone();
        let fetched = tokio::select! {
            res = tokio::time::timeout_at(
                self.crawl_deadline,
                robots::fetch_robots_with_evidence(&self.seed, &self.exec_budget, self.policy),
            ) => res.ok(),
            () = cancel.cancelled() => {
                self.cancelled_by_request = true;
                None
            }
        };
        let (robots_outcome, robots_rules, robots_evidence) = fetched.unwrap_or_else(|| {
            (
                super::robots::RobotsOutcome::Unavailable,
                super::robots::RobotsRules::parse(""),
                super::robots::RobotsEvidence::default(),
            )
        });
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
        let sitemap = if self.crawl_budget.max_depth > 0
            && self.crawl_budget.max_pages > 1
            && !self.cancelled_by_request
        {
            let cancel = self.cancel.clone();
            tokio::select! {
                res = tokio::time::timeout_at(
                    self.crawl_deadline,
                    super::seed_sitemap_urls_and_evidence_with_robots(
                        &self.seed,
                        self.robots_rules.sitemaps(),
                        self.exec_budget,
                        self.policy,
                    ),
                ) => res.ok(),
                () = cancel.cancelled() => {
                    self.cancelled_by_request = true;
                    None
                }
            }
        } else {
            None
        };
        if let Some((seeded_urls, evidences)) = sitemap {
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
        if !self.cancelled_by_request {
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
            let cancel = self.cancel.clone();
            let baseline = tokio::select! {
                res = tokio::time::timeout_at(
                    self.crawl_deadline,
                    collection::probe_soft_404_baseline(&self.seed, self.policy, &probe_budget),
                ) => res.ok().flatten(),
                () = cancel.cancelled() => {
                    self.cancelled_by_request = true;
                    None
                }
            };
            self.soft_404_baseline = baseline.map(Arc::new);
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
        let cancel = self.cancel.clone();
        tokio::select! {
            () = tokio::time::sleep((until - now).min(remaining)) => true,
            () = cancel.cancelled() => {
                self.cancelled_by_request = true;
                false
            }
        }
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
            soft_404_baseline: self.soft_404_baseline.as_ref().map(Arc::clone),
        };
        let target_for_task = entry.target.clone();
        let depth_for_task = entry.depth;
        let task_cache = Arc::clone(&self.cache);
        let prior = self
            .known_validators
            .get(target_for_task.as_str())
            .cloned()
            .and_then(|validators| {
                match (self.prior_cache.get(target_for_task.as_str()), self.store) {
                    (Some(cached), _) => {
                        Some(PriorPage::Cached(Box::new((validators, cached.clone()))))
                    }
                    (None, Some(store)) => Some(PriorPage::Stored(
                        validators,
                        CacheLookup {
                            store: store.clone(),
                            application: self.seed.as_str().to_owned(),
                        },
                    )),
                    (None, None) => None,
                }
            });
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
            && !self.cancelled_by_request
            && self.in_flight.len() < self.effective_limit
            && self.fetched.saturating_add(self.restored_staged) < self.crawl_budget.max_pages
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
                let cancel = self.cancel.clone();
                tokio::select! {
                    () = tokio::time::sleep(delay.min(remaining)) => {}
                    () = cancel.cancelled() => {
                        self.cancelled_by_request = true;
                        self.pending.push(entry);
                        break;
                    }
                }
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
            if self.cancel.is_cancelled() {
                self.cancelled_by_request = true;
            }
            self.fill_workers().await;
            if self.in_flight.is_empty() {
                break;
            }
            if self.deadline_reached || self.cancelled_by_request {
                self.abort_in_flight().await;
                break;
            }
            let cancel = self.cancel.clone();
            let next = tokio::select! {
                next = tokio::time::timeout_at(
                    self.crawl_deadline,
                    self.in_flight.join_next_with_id(),
                ) => next,
                () = cancel.cancelled() => {
                    self.cancelled_by_request = true;
                    self.abort_in_flight().await;
                    break;
                }
            };
            let Ok(next) = next else {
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

    /// Stores the page's HTTP validators and stages completed page evidence for durable
    /// recovery when a store is attached (`netzzwergenwacht-wi8`).
    fn record_validator(&mut self, outcome: &mut PageOutcome) {
        let should_encode = matches!(
            outcome.status,
            PageCrawlStatus::Investigated | PageCrawlStatus::PartiallyInvestigated
        );
        let stage_enabled = self.store.is_some() && should_encode;
        let encoded_json = if should_encode && (outcome.validator.is_some() || stage_enabled) {
            let cached = super::CachedPageEvidence {
                rules_version: super::CACHE_RULES_VERSION,
                config_fingerprint: super::compute_cache_fingerprint(
                    self.policy,
                    self.strategy,
                    self.crawl_budget.max_depth,
                    self.exec_budget.max_response_bytes,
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
            };
            serde_json::to_string(&cached).ok()
        } else {
            None
        };

        if let Some(mut val) = outcome.validator.take() {
            if outcome.status == PageCrawlStatus::ReusedEvidence {
                // Revalidated unchanged via 304: keep the existing cached_page_json row
                // intact instead of cloning and rewriting ~38 KiB per page.
                val.cached_page = None;
                val.preserve_cached_page = true;
            } else if should_encode {
                if stage_enabled && let Some(json) = encoded_json {
                    val.preencoded_cached_page_json = Some(json.clone());
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
                    self.stage_buffer
                        .push(crate::evidence_store::StagedCrawlPage {
                            url: outcome.target.as_str().to_owned(),
                            depth: outcome.depth,
                            page_type: outcome.page_type,
                            status: outcome.status,
                            http_status: outcome.http_status,
                            cached_page_json: json,
                            etag: val.etag.clone(),
                            last_modified: val.last_modified.clone(),
                            recorded_at_unix_secs: now,
                        });
                } else {
                    val.preencoded_cached_page_json = encoded_json;
                }
                val.cached_page = None;
            }
            self.page_validators.push(val);
        } else if stage_enabled && let Some(json) = encoded_json {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            self.stage_buffer
                .push(crate::evidence_store::StagedCrawlPage {
                    url: outcome.target.as_str().to_owned(),
                    depth: outcome.depth,
                    page_type: outcome.page_type,
                    status: outcome.status,
                    http_status: outcome.http_status,
                    cached_page_json: json,
                    etag: None,
                    last_modified: None,
                    recorded_at_unix_secs: now,
                });
        }
    }

    /// Queues same-origin links discovered at `depth`, flagging an exhausted queue bound.
    fn queue_links(&mut self, links: Vec<AuditTarget>, depth: usize) {
        if depth > self.crawl_budget.max_depth {
            return;
        }
        for link in links {
            if !in_crawl_scope(&self.seed, &link) {
                continue;
            }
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
        if !in_crawl_scope(&self.seed, page) {
            return;
        }
        for reference in references {
            if !in_crawl_scope(&self.seed, &reference.url) {
                continue;
            }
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
                outcome.report.as_deref(),
            );
            diag.external_links = outcome.external_links;
            self.page_diagnostics.push(diag);
            if let Some(report) = outcome.report {
                for analyser in &report.analysers {
                    super::accumulate_analyser_totals(&mut self.analysis_totals, analyser);
                }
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

    /// Records a recovery-state failure. It is reported, but it does not make the crawl look
    /// budget-limited: the pages already acquired are still complete.
    fn record_recovery_error(&mut self, message: String) {
        (self.observer)(super::CrawlProgressEvent::InternalError {
            message: message.clone(),
        });
        self.recovery_errors.push(message);
    }

    /// Saves a checkpoint, giving up at the hard deadline so a stalled database can never hold
    /// the crawl, and with it the collected evidence, past the audit budget.
    async fn save_checkpoint_bounded(
        &self,
        evidence_store: &crate::evidence_store::EvidenceStore,
        checkpoint: &crate::evidence_store::CrawlCheckpoint,
    ) -> Result<(), crate::evidence_store::StoreError> {
        tokio::time::timeout_at(
            self.hard_deadline,
            evidence_store.save_checkpoint(checkpoint),
        )
        .await
        .unwrap_or(Err(crate::evidence_store::StoreError::TimedOut))
    }

    /// Flushes buffered staged crawl pages to the store inside the hard deadline.
    /// Returns `true` when the batch was persisted (or empty) so callers only advance a
    /// checkpoint after its matching staged pages are durable.
    async fn flush_staged_pages(&mut self) -> bool {
        if self.stage_buffer.is_empty() {
            return true;
        }
        let Some(evidence_store) = self.store else {
            self.stage_buffer.clear();
            return false;
        };
        let batch = std::mem::take(&mut self.stage_buffer);
        let result = tokio::time::timeout_at(
            self.hard_deadline,
            evidence_store.stage_crawl_pages(self.seed.as_str(), &self.staged_run_id, &batch),
        )
        .await
        .unwrap_or(Err(crate::evidence_store::StoreError::TimedOut));
        if let Err(error) = result {
            self.record_recovery_error(format!("failed to stage crawl pages: {error}"));
            return false;
        }
        true
    }

    /// Saves a progress checkpoint and flushes staged batches every `STAGE_BATCH_SIZE` pages.
    async fn checkpoint_progress(&mut self) {
        if let Some(evidence_store) = self.store
            && self.stage_buffer.len() >= STAGE_BATCH_SIZE
        {
            if !self.flush_staged_pages().await {
                return;
            }
            let cp = crate::evidence_store::CrawlCheckpoint {
                application: self.seed.as_str().to_owned(),
                run_id: self.staged_run_id.clone(),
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
            if let Err(error) = self.save_checkpoint_bounded(evidence_store, &cp).await {
                self.record_recovery_error(format!("failed to persist crawl checkpoint: {error}"));
            }
        }
    }

    /// Persists remaining work when the crawl stopped early; a clean finish keeps the previous
    /// checkpoint until the caller has recorded the final result.
    async fn persist_final_checkpoint(&mut self) {
        let _ = self.flush_staged_pages().await;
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
                    run_id: self.staged_run_id.clone(),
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
                if let Err(error) = self.save_checkpoint_bounded(evidence_store, &cp).await {
                    self.record_recovery_error(format!(
                        "failed to persist crawl checkpoint: {error}"
                    ));
                }
            }
            // A cleanly finished crawl deliberately leaves its last checkpoint in place. The
            // caller clears it only after the final crawl record is durable
            // (`orchestration::persist_crawl_run`), so a crash between the two steps still
            // leaves a recoverable state rather than neither a result nor a checkpoint.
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
        let complete = !self.budget_exhausted
            && !self.deadline_reached
            && !self.cancelled_by_request
            && self.cancelled == 0;

        let (resource_observations, resource_coverage) = self.acquire_shared_resources().await;
        let coverage = self.coverage(complete, resource_coverage);

        self.page_resources.sort();
        self.page_resources.dedup();
        self.page_diagnostics
            .sort_by(|left, right| left.url.cmp(&right.url));
        let mut systemic_issues =
            super::cluster_systemic_issues_from_diagnostics(&self.page_diagnostics);
        systemic_issues.extend(super::cluster_failed_resource_dependencies(
            &resource_observations,
            &self.page_resources,
            &self.pages,
        ));
        let graph_results = self
            .analyse_graph(complete, resource_coverage, &resource_observations)
            .await;
        for analyser in &graph_results {
            super::accumulate_analyser_totals(&mut self.analysis_totals, analyser);
        }
        let analysis_totals = self.analysis_totals.into_values().collect();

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
            recovery_errors: self.recovery_errors,
            browser_sampling: None,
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
            if remaining_for_resources.is_zero()
                || queued_resources.is_empty()
                || self.cancelled_by_request
            {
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
            deadline_reached: self.deadline_reached,
            cancelled_by_request: self.cancelled_by_request,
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
        // The probes must not outlive the audit: past the hard deadline they are reported as
        // not collected, and the site rules that need them mark themselves unavailable.
        let origin_probes = if self.cancelled_by_request {
            None
        } else {
            tokio::time::timeout_at(
                self.hard_deadline,
                crate::collection::ProbeCollector::default().collect_origin_probes_with_baseline(
                    &self.seed,
                    self.policy,
                    &probe_budget,
                    &[],
                    self.soft_404_baseline.as_deref().cloned(),
                ),
            )
            .await
            .ok()
        };

        let graph = ApplicationGraph::from_pages(&self.graph_inputs, complete);
        let mut graph_results = crate::analysis::graph::analyse_with_site_evidence(
            &graph,
            Some(&self.robots_evidence),
            &self.sitemap_evidences,
            origin_probes.as_ref(),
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
        // Application-level findings are identified against the seed, the scope they describe.
        crate::analysis::populate_fingerprints(self.seed.as_str(), &mut graph_results);
        graph_results
    }
}

/// Single same-origin crawl scope gate enforcing ADR 0006 identity rules.
///
/// Allows exact origin matches and canonical aliases (`apex <-> www` and
/// `http -> https` upgrades via [`super::is_canonical_origin_alias`]); blocks
/// cross-origin hosts, port changes and `https -> http` downgrades.
pub(super) fn in_crawl_scope(seed: &AuditTarget, candidate: &AuditTarget) -> bool {
    super::is_canonical_origin_alias(seed, candidate)
}

#[cfg(test)]
mod tests;
