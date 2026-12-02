//! Shared diagnostic engine orchestration for CLI, TUI, MCP, and future GUI clients.
//!
//! Centralises end-to-end `scan` and `check` execution, capability-based
//! instrument selection, conditional cache loading, and strict wall-clock
//! deadline governance under [`ExecutionBudget`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::time::{Instant, timeout_at};

use crate::adapters::{
    DiagnosticInstrument, InstrumentPlan, probe_runtime_capabilities, select_diagnostic_instruments,
};
use crate::analysis::assessment::{QualityAssessment, assess_crawl_summary};
use crate::analysis::{self, AuditReport, RuleSelection};
use crate::brigade::DwarfId;
use crate::collection::{self, ExternalLinkCheck};
use crate::discovery::{
    CrawlBudget, CrawlRequest, CrawlStrategy, CrawlSummary, crawl, sample_browser_on_crawl,
};
use crate::domain::{
    AnalyserResult, AuditTarget, CollectorOutcome, EvidenceSnapshot, ExecutionBudget, TargetPolicy,
};
use crate::evidence_store::{CrawlRecord, EvidenceStore};
use crate::investigation::InvestigationReport;
use crate::patrol::PatrolReport;

/// Shared request contract for an application-wide domain scan (`nzw scan`).
#[derive(Debug, Clone)]
pub struct ScanExecutionRequest {
    /// Validated seed target.
    pub target: AuditTarget,
    /// Crawl bounds (`max_pages`, `max_depth`, `max_duration`).
    pub crawl_budget: CrawlBudget,
    /// Shared execution budget governing all phases end-to-end.
    pub exec_budget: ExecutionBudget,
    /// SSRF target policy.
    pub policy: TargetPolicy,
    /// Crawling strategy (`Http`, `Adaptive`, or `Rendered`).
    pub strategy: CrawlStrategy,
    /// Rule inclusion/exclusion filter.
    pub rule_selection: RuleSelection,
    /// Whether to reuse persisted `ETag`/`Last-Modified` validators and snapshots.
    pub use_cache: bool,
    /// Whether to automatically probe and run optional diagnostic instruments.
    pub auto_instruments: bool,
    /// Explicit browser sample cap (`0` uses auto-selection when enabled).
    pub browser_sample: usize,
    /// Whether to verify reachability of discovered external anchor links.
    pub check_external: bool,
    /// Directory containing `evidence.db`.
    pub evidence_dir: PathBuf,
}

/// Complete outcome of a shared [`execute_scan`] invocation.
#[derive(Debug, Clone)]
pub struct ScanExecutionResult {
    /// Crawl summary, coverage, resources, systemic issues, and graph results.
    pub summary: CrawlSummary,
    /// Opt-in external anchor reachability checks.
    pub external_link_checks: Vec<ExternalLinkCheck>,
    /// Multi-dimensional quality assessment including `fix_first` prioritisation.
    pub quality_assessment: QualityAssessment,
    /// True when the shared end-to-end [`ExecutionBudget::audit_timeout`] ceiling fired.
    pub deadline_exceeded: bool,
    /// Total elapsed wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Absolute shared deadline for collection and final evidence persistence.
    pub audit_deadline: Instant,
}

/// Shared request contract for a single-target deep audit (`nzw check`).
#[derive(Debug, Clone)]
pub struct CheckExecutionRequest {
    /// Validated target URL.
    pub target: AuditTarget,
    /// Shared execution budget governing all phases end-to-end.
    pub budget: ExecutionBudget,
    /// SSRF target policy.
    pub policy: TargetPolicy,
    /// Optional custom `DoH` endpoint for CAA lookups.
    pub caa_doh_endpoint: Option<String>,
    /// Explicitly requested optional instruments.
    pub requested_instruments: BTreeSet<DiagnosticInstrument>,
    /// Whether to automatically select additional available instruments.
    pub auto_instruments: bool,
    /// Whether to verify third-party external anchor links found in the document.
    pub check_external: bool,
}

fn remaining_until(deadline: Instant) -> Option<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() { None } else { Some(rem) }
}

/// Share of a run's budget kept back for persisting its evidence: a tenth, at most 150 ms.
///
/// Runs are given `total - headroom` for their own work, while persistence is bounded by the
/// absolute deadline `start + total`. The run can therefore use its whole slice and still
/// leave time to record what it found, without the audit outliving its budget.
#[must_use]
pub fn finalisation_headroom(total: Duration) -> Duration {
    (total / 10).min(Duration::from_millis(150))
}

/// One absolute deadline for a run and its evidence persistence, with the part of the budget
/// the run itself may spend.
///
/// Every entry point that runs, retains and reports an audit, investigation or patrol creates
/// one at the start. The run is given [`RunDeadline::work_budget`]; persistence is bounded by
/// [`RunDeadline::absolute`], so the whole operation never outlives the total budget.
#[derive(Debug, Clone, Copy)]
pub struct RunDeadline {
    absolute: Instant,
    work: Duration,
}

impl RunDeadline {
    /// Starts the clock for a run with `total` time, reserving [`finalisation_headroom`].
    #[must_use]
    pub fn start(total: Duration) -> Self {
        Self {
            absolute: Instant::now() + total,
            work: total.saturating_sub(finalisation_headroom(total)),
        }
    }

    /// The instant by which the run and its persistence must both be finished.
    #[must_use]
    pub const fn absolute(self) -> Instant {
        self.absolute
    }

    /// The time the run itself may use, leaving the headroom for persistence.
    #[must_use]
    pub const fn work_budget(self) -> Duration {
        self.work
    }
}

/// Executes a bounded domain scan under one strict end-to-end deadline
/// (`exec_budget.audit_timeout`).
pub async fn execute_scan(req: &ScanExecutionRequest) -> ScanExecutionResult {
    execute_scan_observed(req, &|_| {}).await
}

/// Same scan as [`execute_scan`], reporting crawl progress to `observer` as pages are admitted
/// and completed. Every entry point that scans a site goes through here, so they share one
/// deadline, cache, checkpoint and rule selection.
pub async fn execute_scan_observed(
    req: &ScanExecutionRequest,
    observer: crate::discovery::CrawlObserver<'_>,
) -> ScanExecutionResult {
    let started = Instant::now();
    let deadline = started + req.exec_budget.audit_timeout;
    let mut deadline_exceeded = false;

    let (known_validators, prior_cache) = load_scan_cache(req, deadline).await;

    let checkpoint_store = if req.use_cache {
        open_checkpoint_store(req, deadline).await
    } else {
        None
    };

    let crawl_rem = remaining_until(deadline).unwrap_or(Duration::from_millis(1));
    let finalisation_headroom = finalisation_headroom(crawl_rem);
    let crawl_cap = crawl_rem
        .saturating_sub(finalisation_headroom)
        .max(Duration::from_millis(1));
    let bounded_crawl_budget = CrawlBudget {
        max_duration: req.crawl_budget.max_duration.min(crawl_cap),
        ..req.crawl_budget
    };
    let bounded_exec_budget = ExecutionBudget {
        audit_timeout: crawl_cap,
        http_timeout: req.exec_budget.http_timeout.min(crawl_cap),
        ..req.exec_budget
    };
    // The crawl bounds itself: acquisition stops at its own deadline and checkpoint I/O at
    // `bounded_exec_budget.audit_timeout`, both inside `deadline`. It is therefore not wrapped
    // in an outer timeout, which would drop everything collected so far.
    // ponytail: post-acquisition analysis is CPU work bounded by `max_pages`, not by the clock;
    // if profiling shows it can overrun the headroom, give it an explicit time slice.
    let mut summary = crawl({
        let request = CrawlRequest::new(
            req.target.clone(),
            bounded_crawl_budget,
            bounded_exec_budget,
            req.policy,
        )
        .with_cache(&known_validators, &prior_cache)
        .with_strategy(req.strategy)
        .with_observer(observer);
        match checkpoint_store.as_ref() {
            Some(store) => request.with_checkpoint(store, None),
            None => request,
        }
    })
    .await;
    if summary.coverage.deadline_reached || remaining_until(deadline).is_none() {
        deadline_exceeded = true;
    }

    let auto_plan = select_scan_instruments(req, deadline, &mut deadline_exceeded).await;
    run_scan_browser_sampling(
        req,
        auto_plan.as_ref(),
        deadline,
        &mut summary,
        &mut deadline_exceeded,
    )
    .await;
    run_scan_testssl(
        req,
        auto_plan.as_ref(),
        deadline,
        &mut summary,
        &mut deadline_exceeded,
    )
    .await;

    analysis::apply_rule_selection_to_crawl(&mut summary, &req.rule_selection);

    let external_link_checks =
        run_scan_external_links(req, &summary, deadline, &mut deadline_exceeded).await;

    let mut quality_assessment = assess_crawl_summary(&summary);
    quality_assessment.limitations.extend(
        summary
            .recovery_errors
            .iter()
            .map(|error| format!("Crawl recovery state was not fully maintained: {error}")),
    );
    if deadline_exceeded {
        quality_assessment.limitations.push(
            "End-to-end ExecutionBudget deadline reached; remaining optional phases were skipped."
                .to_owned(),
        );
    }

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    ScanExecutionResult {
        summary,
        external_link_checks,
        quality_assessment,
        deadline_exceeded,
        duration_ms,
        audit_deadline: deadline,
    }
}

/// Opens the evidence store used for crawl checkpoints, bounded by the audit deadline.
///
/// Failure only costs resumability, so it degrades to `None`, but the cause is logged so a
/// non-resumable crawl is never mistaken for a deliberate choice.
async fn open_checkpoint_store(
    req: &ScanExecutionRequest,
    deadline: Instant,
) -> Option<EvidenceStore> {
    let db_path = default_evidence_db_path(Some(&req.evidence_dir));
    match timeout_at(deadline, EvidenceStore::open(&db_path)).await {
        Ok(Ok(store)) => Some(store),
        Ok(Err(error)) => {
            tracing::warn!(%error, path = %db_path.display(), "checkpoint store unavailable; crawl will not be resumable");
            None
        }
        Err(_elapsed) => {
            tracing::warn!(path = %db_path.display(), "checkpoint store open exceeded the audit deadline; crawl will not be resumable");
            None
        }
    }
}

async fn load_scan_cache(
    req: &ScanExecutionRequest,
    deadline: Instant,
) -> (
    BTreeMap<String, crate::discovery::HttpValidators>,
    BTreeMap<String, crate::discovery::CachedPageEvidence>,
) {
    if !req.use_cache {
        return (BTreeMap::new(), BTreeMap::new());
    }
    let db_path = req.evidence_dir.join("evidence.db");
    if !db_path.exists() {
        return (BTreeMap::new(), BTreeMap::new());
    }
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(i64::MAX);
    // A cache that cannot be read only costs revalidation (a cold crawl), never correctness,
    // but the operator should still be able to see why the crawl was cold.
    let store = match timeout_at(deadline, EvidenceStore::open(&db_path)).await {
        Ok(Ok(store)) => store,
        Ok(Err(error)) => {
            tracing::warn!(%error, path = %db_path.display(), "evidence cache unavailable; crawling cold");
            return (BTreeMap::new(), BTreeMap::new());
        }
        Err(_elapsed) => {
            tracing::warn!(path = %db_path.display(), "evidence cache open exceeded the audit deadline; crawling cold");
            return (BTreeMap::new(), BTreeMap::new());
        }
    };
    // Only validators are loaded up front, one per page the scan may crawl; each page's cached
    // evidence is read from the same store when that page is acquired (the store is the crawl
    // checkpoint store, opened whenever the cache is in use).
    match timeout_at(
        deadline,
        store.page_validators(req.target.as_str(), 86_400, now, req.crawl_budget.max_pages),
    )
    .await
    {
        Ok(Ok(validators)) => (validators, BTreeMap::new()),
        Ok(Err(error)) => {
            tracing::warn!(%error, "cached page validators unreadable; crawling cold");
            (BTreeMap::new(), BTreeMap::new())
        }
        Err(_elapsed) => {
            tracing::warn!("cached page validators exceeded the audit deadline; crawling cold");
            (BTreeMap::new(), BTreeMap::new())
        }
    }
}

async fn select_scan_instruments(
    req: &ScanExecutionRequest,
    deadline: Instant,
    deadline_exceeded: &mut bool,
) -> Option<InstrumentPlan> {
    if !req.auto_instruments {
        return None;
    }
    if remaining_until(deadline).is_none() {
        *deadline_exceeded = true;
        return None;
    }
    let Ok(caps) = timeout_at(deadline, probe_runtime_capabilities()).await else {
        *deadline_exceeded = true;
        return None;
    };
    let Some(rem) = remaining_until(deadline) else {
        *deadline_exceeded = true;
        return None;
    };
    let rem_budget = ExecutionBudget {
        audit_timeout: rem,
        ..req.exec_budget
    };
    Some(select_diagnostic_instruments(
        &req.target,
        None,
        &caps,
        &rem_budget,
    ))
}

async fn run_scan_browser_sampling(
    req: &ScanExecutionRequest,
    auto_plan: Option<&InstrumentPlan>,
    deadline: Instant,
    summary: &mut CrawlSummary,
    deadline_exceeded: &mut bool,
) {
    let effective_sample = if req.browser_sample > 0 {
        req.browser_sample
    } else if auto_plan.is_some_and(|p| p.is_selected(DiagnosticInstrument::Browser)) {
        3
    } else {
        0
    };
    if effective_sample == 0 {
        return;
    }
    let Some(rem) = remaining_until(deadline) else {
        *deadline_exceeded = true;
        return;
    };
    let browser_budget = ExecutionBudget {
        audit_timeout: rem,
        ..req.exec_budget
    };
    if timeout_at(
        deadline,
        sample_browser_on_crawl(summary, effective_sample, browser_budget, req.policy),
    )
    .await
    .is_err()
    {
        *deadline_exceeded = true;
    }
}

async fn run_scan_testssl(
    req: &ScanExecutionRequest,
    auto_plan: Option<&InstrumentPlan>,
    deadline: Instant,
    summary: &mut CrawlSummary,
    deadline_exceeded: &mut bool,
) {
    let Some(plan) = auto_plan else {
        return;
    };
    if !plan.is_selected(DiagnosticInstrument::Testssl) {
        return;
    }
    let Ok(parsed_url) = url::Url::parse(req.target.as_str()) else {
        return;
    };
    let Some(rem) = remaining_until(deadline) else {
        *deadline_exceeded = true;
        return;
    };
    let testssl_timeout = rem.min(Duration::from_secs(30));
    let Ok(outcome) = timeout_at(
        deadline,
        crate::adapters::testssl::run_testssl_on_target(&parsed_url, testssl_timeout),
    )
    .await
    else {
        *deadline_exceeded = true;
        return;
    };
    let mut findings = Vec::new();
    let mut checks = Vec::new();
    analysis::security::analyse_testssl_outcome(&outcome, &mut findings, &mut checks);
    summary.graph_results.push(AnalyserResult {
        dwarf_id: DwarfId::Sicherheits,
        findings,
        checks,
    });
}

async fn run_scan_external_links(
    req: &ScanExecutionRequest,
    summary: &CrawlSummary,
    deadline: Instant,
    deadline_exceeded: &mut bool,
) -> Vec<ExternalLinkCheck> {
    if !req.check_external {
        return Vec::new();
    }
    let Some(rem) = remaining_until(deadline) else {
        *deadline_exceeded = true;
        return Vec::new();
    };
    let ext_urls: Vec<String> = summary
        .page_diagnostics
        .iter()
        .flat_map(|d| d.external_links.iter().cloned())
        .collect();
    let ext_budget = ExecutionBudget {
        audit_timeout: rem,
        ..req.exec_budget
    };
    if let Ok(checks) = timeout_at(
        deadline,
        collection::check_external_links(&ext_urls, &ext_budget, req.policy, 25),
    )
    .await
    {
        checks
    } else {
        *deadline_exceeded = true;
        Vec::new()
    }
}

/// Executes a bounded single-target audit (`nzw check`) under one strict
/// end-to-end deadline (`budget.audit_timeout`).
pub async fn execute_check(req: &CheckExecutionRequest) -> AuditReport {
    execute_check_observed(req, &crate::events::DiagnosticEventSink::noop())
        .await
        .report
}

/// What a single-target audit collected and concluded.
#[derive(Debug)]
pub struct CheckExecution {
    /// Evidence the audit collected; kept for interactive exploration.
    pub snapshot: EvidenceSnapshot,
    /// Analysis of that evidence.
    pub report: AuditReport,
}

/// Same audit as [`execute_check`], streaming collector and analysis events to `sink` and
/// returning the collected snapshot alongside the report. Every entry point that runs a
/// single-target audit goes through here, so they share one deadline and one instrument plan.
pub async fn execute_check_observed(
    req: &CheckExecutionRequest,
    sink: &crate::events::DiagnosticEventSink,
) -> CheckExecution {
    use crate::events::CollectorId;
    let target_str = req.target.as_str();
    let deadline = Instant::now() + req.budget.audit_timeout;
    sink.emit_collection_started(target_str, CollectorId::Http);
    if target_str.starts_with("https://") {
        sink.emit_collection_started(target_str, CollectorId::Tls);
    }
    let mut snapshot = collection::collect_http_with_caa_endpoint(
        &req.target,
        &req.budget,
        req.policy,
        req.caa_doh_endpoint.as_deref(),
    )
    .await;
    sink.emit_collector_outcome(target_str, CollectorId::Http, &snapshot.http);
    sink.emit_collector_outcome(target_str, CollectorId::Tls, &snapshot.tls);

    let plan = if req.auto_instruments {
        if let Some(rem) = remaining_until(deadline) {
            if let Ok(caps) = timeout_at(deadline, probe_runtime_capabilities()).await {
                let rem_budget = ExecutionBudget {
                    audit_timeout: rem,
                    ..req.budget
                };
                Some(select_diagnostic_instruments(
                    &req.target,
                    Some(&snapshot),
                    &caps,
                    &rem_budget,
                ))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let should_run = |inst: DiagnosticInstrument| {
        req.requested_instruments.contains(&inst)
            || plan.as_ref().is_some_and(|p| p.is_selected(inst))
    };

    if should_run(DiagnosticInstrument::Lighthouse) {
        sink.emit_collection_started(target_str, CollectorId::Lighthouse);
        snapshot.lighthouse = run_bounded_adapter(deadline, |rem| {
            crate::adapters::lighthouse::run_lighthouse_with_policy(&req.target, rem, req.policy)
        })
        .await;
        sink.emit_collector_outcome(target_str, CollectorId::Lighthouse, &snapshot.lighthouse);
    }
    if should_run(DiagnosticInstrument::Browser) {
        sink.emit_collection_started(target_str, CollectorId::Browser);
        snapshot.browser = run_bounded_adapter(deadline, |rem| {
            crate::adapters::browser::run_browser_with_policy(&req.target, rem, req.policy)
        })
        .await;
        sink.emit_collector_outcome(target_str, CollectorId::Browser, &snapshot.browser);
    }
    if should_run(DiagnosticInstrument::Axe) {
        sink.emit_collection_started(target_str, CollectorId::Axe);
        snapshot.axe = run_bounded_adapter(deadline, |rem| {
            crate::adapters::axe::run_axe(&req.target, rem)
        })
        .await;
        sink.emit_collector_outcome(target_str, CollectorId::Axe, &snapshot.axe);
    }

    collection::hydrate_browser_tls_and_caa(&mut snapshot);

    let origin_probes = if let Some(rem) = remaining_until(deadline) {
        let probe_budget = ExecutionBudget {
            audit_timeout: rem,
            ..req.budget
        };
        timeout_at(
            deadline,
            collection::ProbeCollector::default().collect_origin_probes(
                &req.target,
                req.policy,
                &probe_budget,
                &[],
            ),
        )
        .await
        .ok()
    } else {
        None
    };

    snapshot.external_links = collect_check_external_links(req, &snapshot, deadline).await;

    let mut report =
        analysis::run_all_with_events_and_probes(&snapshot, origin_probes.as_ref(), sink);
    apply_check_vnu_and_testssl(req, &snapshot, plan.as_ref(), deadline, &mut report).await;
    CheckExecution { snapshot, report }
}

async fn run_bounded_adapter<T, F, Fut>(deadline: Instant, f: F) -> CollectorOutcome<T>
where
    F: FnOnce(Duration) -> Fut,
    Fut: std::future::Future<Output = CollectorOutcome<T>>,
{
    let Some(rem) = remaining_until(deadline) else {
        return CollectorOutcome::Skipped {
            reason: "shared audit_timeout budget exhausted".to_owned(),
        };
    };
    timeout_at(deadline, f(rem))
        .await
        .unwrap_or_else(|_| CollectorOutcome::Skipped {
            reason: "shared audit_timeout budget exhausted".to_owned(),
        })
}

async fn collect_check_external_links(
    req: &CheckExecutionRequest,
    snapshot: &EvidenceSnapshot,
    deadline: Instant,
) -> CollectorOutcome<crate::domain::ExternalLinksEvidence> {
    if !req.check_external {
        return CollectorOutcome::Skipped {
            reason:
                "external link checks disabled by policy ([policy] external_link_checks = false)"
                    .to_owned(),
        };
    }
    let (CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. }) =
        &snapshot.http
    else {
        return CollectorOutcome::Skipped {
            reason: "no HTML document available for external link extraction".to_owned(),
        };
    };
    if data.body_truncated {
        return CollectorOutcome::Skipped {
            reason: "no complete HTML document available for external link extraction".to_owned(),
        };
    }
    let Some(rem) = remaining_until(deadline) else {
        return CollectorOutcome::Skipped {
            reason: "shared audit_timeout budget exhausted".to_owned(),
        };
    };
    let obs = analysis::document::DocumentObservations::from_html(&data.body_text);
    let hrefs: Vec<String> = obs.links.into_iter().map(|l| l.href).collect();
    let links_budget = ExecutionBudget {
        audit_timeout: rem.min(Duration::from_secs(30)),
        http_timeout: req.budget.http_timeout.min(Duration::from_secs(10)),
        max_redirects: 3,
        max_response_bytes: 8 * 1024,
        max_concurrency: req.budget.max_concurrency.clamp(1, 8),
    };
    let origin_host = url::Url::parse(req.target.as_str())
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    timeout_at(
        deadline,
        collection::external_links::ExternalLinkCollector::default().check_links_with_policy(
            &origin_host,
            hrefs,
            &links_budget,
            req.policy,
        ),
    )
    .await
    .unwrap_or_else(|_| CollectorOutcome::Skipped {
        reason: "shared audit_timeout budget exhausted".to_owned(),
    })
}

async fn apply_check_vnu_and_testssl(
    req: &CheckExecutionRequest,
    snapshot: &EvidenceSnapshot,
    plan: Option<&InstrumentPlan>,
    deadline: Instant,
    report: &mut AuditReport,
) {
    let Some(plan) = plan else {
        return;
    };
    if plan.is_selected(DiagnosticInstrument::Vnu)
        && let CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } =
            &snapshot.http
        && let Some(rem) = remaining_until(deadline)
        && let Ok(vnu_outcome) = timeout_at(
            deadline,
            crate::adapters::vnu::run_vnu_on_html(&data.body_text, rem),
        )
        .await
        && let Some(struktur) = report
            .analysers
            .iter_mut()
            .find(|a| a.dwarf_id == DwarfId::Struktur)
    {
        analysis::semantics::analyse_vnu_outcome(
            &vnu_outcome,
            &mut struktur.findings,
            &mut struktur.checks,
        );
    }
    if plan.is_selected(DiagnosticInstrument::Testssl)
        && let Ok(parsed_url) = url::Url::parse(req.target.as_str())
        && let Some(rem) = remaining_until(deadline)
        && let Ok(testssl_outcome) = timeout_at(
            deadline,
            crate::adapters::testssl::run_testssl_on_target(&parsed_url, rem),
        )
        .await
        && let Some(sec) = report
            .analysers
            .iter_mut()
            .find(|a| a.dwarf_id == DwarfId::Sicherheits)
    {
        analysis::security::analyse_testssl_outcome(
            &testssl_outcome,
            &mut sec.findings,
            &mut sec.checks,
        );
    }
}

/// Returns the canonical `evidence.db` path inside `evidence_dir` (defaulting to
/// `.nzw/evidence/evidence.db`).
#[must_use]
pub fn default_evidence_db_path(evidence_dir: Option<&Path>) -> PathBuf {
    evidence_dir
        .unwrap_or_else(|| Path::new(".nzw/evidence"))
        .join("evidence.db")
}

/// Why a run could not be retained in the evidence store.
#[derive(Debug, thiserror::Error)]
pub enum PersistError {
    /// The store could not be opened or written.
    #[error("{0}")]
    Store(#[from] crate::evidence_store::StoreError),
    /// Persistence did not finish within its bounded finalisation window.
    #[error("bounded evidence persistence timeout exceeded")]
    TimedOut,
}

/// Persists a `scan` crawl summary into [`EvidenceStore`] within a bounded
/// finalisation timeout so persistence never hangs past the run governor.
///
/// When the crawl completed, the crawl checkpoint is cleared only after the run has been
/// recorded, so an interruption between the two steps never loses both.
///
/// # Errors
///
/// Returns a [`PersistError`] if the store cannot be opened, the write fails, or
/// the bounded finalisation timeout expires.
pub async fn persist_crawl_run(
    db_path: &Path,
    run_id: &str,
    application: &str,
    summary: &CrawlSummary,
    recorded_at_unix_secs: u64,
    deadline: Option<Instant>,
) -> Result<(), PersistError> {
    let persistence = async {
        let store = EvidenceStore::open(db_path).await?;
        store
            .record_crawl(CrawlRecord {
                run_id,
                application,
                summary,
                recorded_at_unix_secs,
            })
            .await?;
        // Recovery state is removed only after the completed run is durable. A failure to
        // clear it is safe to ignore: the next scan resumes from a stale frontier and
        // re-acquires, which costs time but loses nothing.
        if summary.coverage.complete
            && !summary.budget_exhausted
            && let Err(error) = store.clear_checkpoint(application).await
        {
            tracing::warn!(%error, application, "completed crawl recorded but its checkpoint was not cleared");
        }
        Ok(())
    };
    let bounded = match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, persistence).await,
        None => tokio::time::timeout(Duration::from_secs(10), persistence).await,
    };
    match bounded {
        Ok(res) => res,
        Err(_) => Err(PersistError::TimedOut),
    }
}

/// Persists a single-target `check` [`AuditReport`] into [`EvidenceStore`].
///
/// # Errors
///
/// Returns a [`PersistError`] if the store cannot be opened, the report write fails, or
/// `deadline` passes first.
pub async fn persist_audit_run(
    db_path: &Path,
    run_id: &str,
    report: &AuditReport,
    deadline: Instant,
) -> Result<(), PersistError> {
    let persistence = async {
        let store = EvidenceStore::open(db_path).await?;
        store
            .record_audit_report(
                run_id,
                report.target.as_str(),
                report,
                report.captured_at_unix_secs,
            )
            .await
            .map_err(PersistError::from)
    };
    tokio::time::timeout_at(deadline, persistence)
        .await
        .unwrap_or(Err(PersistError::TimedOut))
}

/// Persists an `investigate` run's initial report (when captured) into [`EvidenceStore`].
///
/// # Errors
///
/// Returns a [`PersistError`] if the store cannot be opened, the report write fails, or
/// `deadline` passes first.
pub async fn persist_investigation_run(
    db_path: &Path,
    report: &InvestigationReport,
    deadline: Instant,
) -> Result<(), PersistError> {
    let Some(initial) = &report.initial_report else {
        return Ok(());
    };
    let run_id = format!("investigate-{}", report.id.0);
    persist_audit_run(db_path, &run_id, initial, deadline).await
}

/// Persists a `patrol` run's embedded investigation report (when present) or
/// cross-page graph findings into [`EvidenceStore`].
///
/// # Errors
///
/// Returns a [`PersistError`] if the store cannot be opened, the report write fails, or
/// `deadline` passes first.
pub async fn persist_patrol_run(
    db_path: &Path,
    report: &PatrolReport,
    deadline: Instant,
) -> Result<(), PersistError> {
    if let Some(initial) = report
        .investigation
        .as_ref()
        .and_then(|inv| inv.initial_report.as_ref())
    {
        let run_id = format!("patrol-{}", report.patrol_id);
        return persist_audit_run(db_path, &run_id, initial, deadline).await;
    }
    if report.graph_results.is_empty() {
        return Ok(());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let snapshot = EvidenceSnapshot {
        target: report.target.clone(),
        captured_at_unix_secs: now,
        http: CollectorOutcome::Skipped {
            reason: "patrol summary persistence".to_owned(),
        },
        tls: CollectorOutcome::Skipped {
            reason: "patrol summary persistence".to_owned(),
        },
        browser: CollectorOutcome::Skipped {
            reason: "patrol summary persistence".to_owned(),
        },
        lighthouse: CollectorOutcome::Skipped {
            reason: "patrol summary persistence".to_owned(),
        },
        axe: CollectorOutcome::Skipped {
            reason: "patrol summary persistence".to_owned(),
        },
        external_links: CollectorOutcome::Skipped {
            reason: "patrol summary persistence".to_owned(),
        },
        user_agent_comparisons: CollectorOutcome::Skipped {
            reason: "patrol summary persistence".to_owned(),
        },
    };
    let mut audit = analysis::run_all(&snapshot);
    audit.analysers = report.graph_results.clone();
    let run_id = format!("patrol-{}", report.patrol_id);
    persist_audit_run(db_path, &run_id, &audit, deadline).await
}

#[cfg(test)]
mod tests;
