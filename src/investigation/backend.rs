//! Diagnostic backend seam: live collection and routing.

use crate::adapters;
use crate::brigade::DwarfId;
use crate::collection;
use crate::discovery::{self, CrawlBudget, CrawlSummary};
use crate::domain::{
    AuditTarget, AxeEvidence, BrowserEvidence, CollectorOutcome, EvidenceSnapshot, ExecutionBudget,
    LighthouseMetrics, TargetPolicy,
};
use crate::intelligence::LlmProvider;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

/// Boxed future for diagnostic evidence collection.
pub type CollectFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// [`crate::intelligence::ProviderRouter`] that returns one provider for every agent.
///
/// Existing single-provider callers keep working unchanged, while routed callers can
/// supply per-dwarf providers without a second investigation loop.
pub struct SingleProviderRouter<'a>(pub &'a dyn LlmProvider);

/// Typed diagnostic evidence backend enabling deterministic offline tests.
pub trait DiagnosticBackend: Send + Sync {
    /// Collects Level 1 HTTP/TLS snapshot.
    fn collect_http<'a>(
        &'a self,
        target: &'a AuditTarget,
        budget: ExecutionBudget,
        policy: TargetPolicy,
    ) -> CollectFuture<'a, EvidenceSnapshot>;

    /// Collects Level 2 headless browser runtime and layout evidence.
    fn collect_browser<'a>(
        &'a self,
        target: &'a AuditTarget,
        timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<BrowserEvidence>>;

    /// Collects Level 2 `axe-core` accessibility evidence.
    fn collect_axe<'a>(
        &'a self,
        target: &'a AuditTarget,
        timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<AxeEvidence>>;

    /// Collects Level 2 Lighthouse performance metrics.
    fn collect_lighthouse<'a>(
        &'a self,
        target: &'a AuditTarget,
        timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<LighthouseMetrics>>;

    /// Performs a bounded same-origin crawl and systemic issue clustering.
    fn collect_crawl<'a>(
        &'a self,
        target: &'a AuditTarget,
        crawl_budget: CrawlBudget,
        exec_budget: ExecutionBudget,
        policy: TargetPolicy,
    ) -> CollectFuture<'a, CrawlSummary>;
}

/// Production diagnostic backend delegating to `collection` and `adapters`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LiveDiagnosticBackend;

impl crate::intelligence::ProviderRouter for SingleProviderRouter<'_> {
    fn resolve_for_dwarf(&self, _dwarf_id: DwarfId) -> Option<&dyn LlmProvider> {
        Some(self.0)
    }
}

impl DiagnosticBackend for LiveDiagnosticBackend {
    fn collect_http<'a>(
        &'a self,
        target: &'a AuditTarget,
        budget: ExecutionBudget,
        policy: TargetPolicy,
    ) -> CollectFuture<'a, EvidenceSnapshot> {
        Box::pin(async move { collection::collect_http(target, &budget, policy).await })
    }

    fn collect_browser<'a>(
        &'a self,
        target: &'a AuditTarget,
        timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<BrowserEvidence>> {
        Box::pin(adapters::browser::run_browser(target, timeout))
    }

    fn collect_axe<'a>(
        &'a self,
        target: &'a AuditTarget,
        timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<AxeEvidence>> {
        Box::pin(adapters::axe::run_axe(target, timeout))
    }

    fn collect_lighthouse<'a>(
        &'a self,
        target: &'a AuditTarget,
        timeout: Duration,
    ) -> CollectFuture<'a, CollectorOutcome<LighthouseMetrics>> {
        Box::pin(adapters::lighthouse::run_lighthouse(target, timeout))
    }

    fn collect_crawl<'a>(
        &'a self,
        target: &'a AuditTarget,
        crawl_budget: CrawlBudget,
        exec_budget: ExecutionBudget,
        policy: TargetPolicy,
    ) -> CollectFuture<'a, CrawlSummary> {
        let seed = target.clone();
        Box::pin(async move {
            discovery::crawl_and_cluster(seed, crawl_budget, exec_budget, policy).await
        })
    }
}
