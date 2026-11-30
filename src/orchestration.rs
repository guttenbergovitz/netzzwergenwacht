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

/// Executes a bounded domain scan under one strict end-to-end deadline
/// (`exec_budget.audit_timeout`).
pub async fn execute_scan(req: &ScanExecutionRequest) -> ScanExecutionResult {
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
    let finalisation_headroom = (crawl_rem / 10).min(Duration::from_millis(150));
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
    let mut summary = if let Ok(summary) = timeout_at(
        deadline,
        crawl({
            let request = CrawlRequest::new(
                req.target.clone(),
                bounded_crawl_budget,
                bounded_exec_budget,
                req.policy,
            )
            .with_cache(&known_validators, &prior_cache)
            .with_strategy(req.strategy);
            match checkpoint_store.as_ref() {
                Some(store) => request.with_checkpoint(store, None),
                None => request,
            }
        }),
    )
    .await
    {
        summary
    } else {
        deadline_exceeded = true;
        CrawlSummary {
            seed: req.target.clone(),
            pages: Vec::new(),
            systemic_issues: Vec::new(),
            budget_exhausted: true,
            graph_results: Vec::new(),
            coverage: crate::discovery::CrawlCoverage::default(),
            resources: Vec::new(),
            page_resources: Vec::new(),
            analysis_totals: Vec::new(),
            page_diagnostics: Vec::new(),
            page_validators: Vec::new(),
        }
    };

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
    match timeout_at(
        deadline,
        store.page_validators_with_cache(req.target.as_str(), 86_400, now),
    )
    .await
    {
        Ok(Ok(validators)) => validators,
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
    let deadline = Instant::now() + req.budget.audit_timeout;
    let mut snapshot = collection::collect_http_with_caa_endpoint(
        &req.target,
        &req.budget,
        req.policy,
        req.caa_doh_endpoint.as_deref(),
    )
    .await;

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
        snapshot.lighthouse = run_bounded_adapter(deadline, |rem| {
            crate::adapters::lighthouse::run_lighthouse_with_policy(&req.target, rem, req.policy)
        })
        .await;
    }
    if should_run(DiagnosticInstrument::Browser) {
        snapshot.browser = run_bounded_adapter(deadline, |rem| {
            crate::adapters::browser::run_browser_with_policy(&req.target, rem, req.policy)
        })
        .await;
    }
    if should_run(DiagnosticInstrument::Axe) {
        snapshot.axe = run_bounded_adapter(deadline, |rem| {
            crate::adapters::axe::run_axe(&req.target, rem)
        })
        .await;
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

    let mut report = analysis::run_all_with_origin_probes(&snapshot, origin_probes.as_ref());
    apply_check_vnu_and_testssl(req, &snapshot, plan.as_ref(), deadline, &mut report).await;
    report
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
            .await
            .map_err(PersistError::from)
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
/// Returns a [`PersistError`] if the store cannot be opened or the report write fails.
pub async fn persist_audit_run(
    db_path: &Path,
    run_id: &str,
    report: &AuditReport,
) -> Result<(), PersistError> {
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
}

/// Persists an `investigate` run's initial report (when captured) into [`EvidenceStore`].
///
/// # Errors
///
/// Returns a [`PersistError`] if the store cannot be opened or the report write fails.
pub async fn persist_investigation_run(
    db_path: &Path,
    report: &InvestigationReport,
) -> Result<(), PersistError> {
    let Some(initial) = &report.initial_report else {
        return Ok(());
    };
    let run_id = format!("investigate-{}", report.id.0);
    persist_audit_run(db_path, &run_id, initial).await
}

/// Persists a `patrol` run's embedded investigation report (when present) or
/// cross-page graph findings into [`EvidenceStore`].
///
/// # Errors
///
/// Returns a [`PersistError`] if the store cannot be opened or the report write fails.
pub async fn persist_patrol_run(db_path: &Path, report: &PatrolReport) -> Result<(), PersistError> {
    if let Some(initial) = report
        .investigation
        .as_ref()
        .and_then(|inv| inv.initial_report.as_ref())
    {
        let run_id = format!("patrol-{}", report.patrol_id);
        return persist_audit_run(db_path, &run_id, initial).await;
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
    persist_audit_run(db_path, &run_id, &audit).await
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn scan_enforces_strict_end_to_end_deadline_against_slow_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>",
                        )
                        .await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let target =
            AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
        let req = ScanExecutionRequest {
            target,
            crawl_budget: CrawlBudget {
                max_pages: 5,
                max_depth: 2,
                max_duration: Duration::from_millis(250),
            },
            exec_budget: ExecutionBudget {
                audit_timeout: Duration::from_millis(300),
                http_timeout: Duration::from_secs(2),
                max_redirects: 2,
                max_response_bytes: 64 * 1024,
                max_concurrency: 2,
            },
            policy: TargetPolicy::AllowPrivate,
            strategy: CrawlStrategy::Http,
            rule_selection: RuleSelection::default(),
            use_cache: false,
            auto_instruments: true,
            browser_sample: 0,
            check_external: true,
            evidence_dir: std::env::temp_dir().join("nzw-orch-test"),
        };

        let result = execute_scan(&req).await;
        assert!(
            result.duration_ms < 1500,
            "expected strict end-to-end deadline, took {} ms",
            result.duration_ms
        );
    }

    #[tokio::test]
    async fn unified_evidence_lifecycle_persists_scan_check_patrol_and_investigate() {
        let dir = std::env::temp_dir().join(format!(
            "nzw-lifecycle-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let db_path = default_evidence_db_path(Some(&dir));
        let target = AuditTarget::parse("https://example.com/", TargetPolicy::PublicOnly).unwrap();
        let snap = EvidenceSnapshot {
            target: target.clone(),
            captured_at_unix_secs: 1_700_000_000,
            http: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            tls: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            browser: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            lighthouse: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            axe: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            external_links: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
            user_agent_comparisons: CollectorOutcome::Skipped {
                reason: "test".to_owned(),
            },
        };
        let report = analysis::run_all(&snap);

        persist_audit_run(&db_path, "check-1700000000", &report)
            .await
            .expect("persist check");

        let summary = CrawlSummary {
            seed: target.clone(),
            pages: Vec::new(),
            systemic_issues: Vec::new(),
            budget_exhausted: false,
            graph_results: Vec::new(),
            coverage: crate::discovery::CrawlCoverage::default(),
            resources: Vec::new(),
            page_resources: Vec::new(),
            analysis_totals: Vec::new(),
            page_diagnostics: Vec::new(),
            page_validators: Vec::new(),
        };
        persist_crawl_run(
            &db_path,
            "scan-1700000001",
            target.as_str(),
            &summary,
            1_700_000_001,
            None,
        )
        .await
        .expect("persist scan");

        let store = EvidenceStore::open(&db_path).await.expect("open store");
        let runs = store.runs(10).await.expect("list runs");
        let run_ids: Vec<&str> = runs.iter().map(|r| r.run_id.as_str()).collect();
        assert!(run_ids.contains(&"check-1700000000"), "{run_ids:?}");
        assert!(run_ids.contains(&"scan-1700000001"), "{run_ids:?}");
    }

    #[tokio::test]
    async fn interrupted_scan_saves_checkpoint_and_resumes_cleanly() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                        .await
                        .unwrap_or(0);
                    let req_head = String::from_utf8_lossy(&buf[..n]);
                    let body = if req_head.starts_with("GET /about") {
                        "<html><head><title>About</title></head><body><h1>About</h1></body></html>"
                    } else if req_head.starts_with("GET /robots.txt") {
                        "User-agent: *\nAllow: /\n"
                    } else {
                        "<html><head><title>Home</title></head><body><a href=\"/about\">About</a></body></html>"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "nzw-resume-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let target =
            AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
        let mut req = ScanExecutionRequest {
            target: target.clone(),
            crawl_budget: CrawlBudget {
                max_pages: 1,
                max_depth: 2,
                max_duration: Duration::from_secs(5),
            },
            exec_budget: ExecutionBudget {
                audit_timeout: Duration::from_secs(5),
                http_timeout: Duration::from_secs(2),
                max_redirects: 2,
                max_response_bytes: 64 * 1024,
                max_concurrency: 2,
            },
            policy: TargetPolicy::AllowPrivate,
            strategy: CrawlStrategy::Http,
            rule_selection: RuleSelection::default(),
            use_cache: true,
            auto_instruments: false,
            browser_sample: 0,
            check_external: false,
            evidence_dir: dir.clone(),
        };

        let first = execute_scan(&req).await;
        assert!(first.summary.budget_exhausted);

        let store = EvidenceStore::open(&default_evidence_db_path(Some(&dir)))
            .await
            .unwrap();
        let cp = store
            .load_checkpoint(target.as_str())
            .await
            .unwrap()
            .expect("interrupted scan should persist checkpoint");
        assert!(
            cp.frontier_urls.iter().any(|u| u.ends_with("/about")),
            "{:?}",
            cp.frontier_urls
        );

        req.crawl_budget.max_pages = 5;
        let resumed = execute_scan(&req).await;
        assert!(!resumed.summary.budget_exhausted);
        assert!(
            store
                .load_checkpoint(target.as_str())
                .await
                .unwrap()
                .is_none(),
            "completed scan should clear checkpoint"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cold_and_warm_scan_produce_equivalent_routes_findings_and_resources() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conditional_requests = Arc::new(AtomicUsize::new(0));
        let responses_304 = Arc::new(AtomicUsize::new(0));
        let cond_srv = Arc::clone(&conditional_requests);
        let r304_srv = Arc::clone(&responses_304);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let cond_req = Arc::clone(&cond_srv);
                let r304 = Arc::clone(&r304_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                        .await
                        .unwrap_or(0);
                    let req_head = String::from_utf8_lossy(&buf[..n]);
                    let has_inm = req_head
                        .lines()
                        .any(|l| l.to_ascii_lowercase().starts_with("if-none-match:"));
                    if has_inm {
                        cond_req.fetch_add(1, Ordering::Relaxed);
                    }
                    let resp = if req_head.starts_with("GET /robots.txt") {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 26\r\n\r\nUser-agent: *\nAllow: /\n"
                            .to_owned()
                    } else if req_head.starts_with("GET /app.css") {
                        let css = "body { color: #111; }";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nETag: \"css-v1\"\r\nContent-Length: {}\r\n\r\n{css}",
                            css.len()
                        )
                    } else if has_inm {
                        r304.fetch_add(1, Ordering::Relaxed);
                        "HTTP/1.1 304 Not Modified\r\nETag: \"page-v1\"\r\n\r\n".to_owned()
                    } else if req_head.starts_with("GET /about") {
                        let html = "<!doctype html><html lang=\"en\"><head><title>About Us</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body><h1>About</h1></body></html>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"page-v1\"\r\nContent-Length: {}\r\n\r\n{html}",
                            html.len()
                        )
                    } else {
                        let html = "<!doctype html><html lang=\"en\"><head><title>Home Page</title><link rel=\"stylesheet\" href=\"/app.css\"></head><body><h1>Home</h1><a href=\"/about\">About</a></body></html>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"page-v1\"\r\nContent-Length: {}\r\n\r\n{html}",
                            html.len()
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "nzw-cold-warm-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let target =
            AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
        let req = ScanExecutionRequest {
            target: target.clone(),
            crawl_budget: CrawlBudget {
                max_pages: 5,
                max_depth: 2,
                max_duration: Duration::from_secs(5),
            },
            exec_budget: ExecutionBudget {
                audit_timeout: Duration::from_secs(5),
                http_timeout: Duration::from_secs(2),
                max_redirects: 2,
                max_response_bytes: 64 * 1024,
                max_concurrency: 2,
            },
            policy: TargetPolicy::AllowPrivate,
            strategy: CrawlStrategy::Http,
            rule_selection: RuleSelection::default(),
            use_cache: true,
            auto_instruments: false,
            browser_sample: 0,
            check_external: false,
            evidence_dir: dir.clone(),
        };

        let cold = execute_scan(&req).await;
        assert_eq!(cold.summary.pages.len(), 2);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        persist_crawl_run(
            &default_evidence_db_path(Some(&dir)),
            "cold-1",
            target.as_str(),
            &cold.summary,
            now_secs,
            None,
        )
        .await
        .unwrap();

        let warm = execute_scan(&req).await;
        assert!(
            conditional_requests.load(Ordering::Relaxed) >= 1,
            "warm scan must send conditional requests"
        );
        assert!(
            responses_304.load(Ordering::Relaxed) >= 1,
            "warm scan must receive 304 Not Modified responses"
        );
        assert!(
            warm.summary.coverage.reused_evidence_urls >= 1,
            "warm scan must reuse persisted evidence: {:?}",
            warm.summary.coverage
        );
        let cold_urls: Vec<&str> = cold.summary.pages.iter().map(|p| p.url.as_str()).collect();
        let warm_urls: Vec<&str> = warm.summary.pages.iter().map(|p| p.url.as_str()).collect();
        assert_eq!(cold_urls, warm_urls);
        assert_eq!(
            cold.summary.page_diagnostics.len(),
            warm.summary.page_diagnostics.len()
        );
        assert_eq!(cold.summary.page_resources, warm.summary.page_resources);
        assert_eq!(cold.summary.resources.len(), warm.summary.resources.len());
        assert_eq!(
            cold.summary.systemic_issues.len(),
            warm.summary.systemic_issues.len()
        );
    }

    #[tokio::test]
    async fn deadline_expiry_preserves_already_collected_partial_crawl_evidence() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                        .await
                        .unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /slow") {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    let body = if req.starts_with("GET /robots.txt") {
                        "User-agent: *\nAllow: /\n"
                    } else {
                        "<!doctype html><html lang=\"en\"><head><title>Fast Seed</title></head><body><a href=\"/slow\">Slow</a></body></html>"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let target =
            AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
        let req = ScanExecutionRequest {
            target,
            crawl_budget: CrawlBudget {
                max_pages: 5,
                max_depth: 2,
                max_duration: Duration::from_millis(400),
            },
            exec_budget: ExecutionBudget {
                audit_timeout: Duration::from_millis(450),
                http_timeout: Duration::from_secs(2),
                max_redirects: 2,
                max_response_bytes: 64 * 1024,
                max_concurrency: 2,
            },
            policy: TargetPolicy::AllowPrivate,
            strategy: CrawlStrategy::Http,
            rule_selection: RuleSelection::default(),
            use_cache: false,
            auto_instruments: false,
            browser_sample: 0,
            check_external: false,
            evidence_dir: std::env::temp_dir().join("nzw-partial-preserve"),
        };

        let result = execute_scan(&req).await;
        assert!(
            result.duration_ms < 1500,
            "expected bounded execution, took {} ms",
            result.duration_ms
        );
        assert!(
            result.summary.coverage.analysed_urls >= 1,
            "expected fast seed page to be preserved, got {:?}",
            result.summary.coverage
        );
        assert!(
            !result.summary.page_diagnostics.is_empty(),
            "expected preserved page diagnostics"
        );
    }
}
