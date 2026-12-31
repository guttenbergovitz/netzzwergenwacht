//! Local application service of the Workbench.
//!
//! The one place an interface that runs the engine in its own process goes through: start a
//! scan or a check, follow it, cancel it, and read back what was recorded. It owns no diagnostic
//! logic. Runs go through the shared orchestration, each is recorded in the evidence store with
//! the verdicts it was given, and everything it returns is a `nzw-contracts` type, so an
//! interface that cannot link the engine can show it.
//!
//! This is a concrete service. A remote implementation, when one exists, will need the same
//! methods, and the trait that joins the two is added with it, not before.

pub mod agent;
mod comparison;
mod export;
pub mod recheck;
mod summary;
mod trend;
mod views;
pub use views::topology_risk;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nzw_contracts::export::{EXPORT_FINDINGS, ExportFile, ExportFormat, ExportRequest};
use nzw_contracts::filter::FindingFilter;
use nzw_contracts::finding::Severity;
use nzw_contracts::run_lifecycle::{LifecycleEvent, RunLifecycleState};
use nzw_contracts::summary::SummaryView;
use nzw_contracts::trend::{TREND_SCAN_RUNS, TrendView};
use nzw_contracts::workbench::{
    FindingQuery, FindingView, OVERVIEW_FINDINGS, OverviewView, RESOURCE_REFERRING_PAGES,
    ResourceView, RunComparisonView, RunDetailView, RunEvent, RunRef, RunRequest, RunSummaryView,
    ScanRequest, ToolView,
};
use tokio::sync::mpsc;

use crate::analysis::assessment::assess_audit_report;
use crate::cancellation::{CancellationHandle, CancellationSignal};
use crate::config::{PolicyConfig, evaluate_crawl_policy, evaluate_policy};
use crate::discovery::{CrawlBudget, CrawlProgressEvent, CrawlStrategy};
use crate::domain::{AuditTarget, ExecutionBudget, TargetError, TargetPolicy};
use crate::events::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, DiagnosticEventPayload, RunId, diagnostic_event_channel,
};
use crate::evidence_store::{EvidenceStore, RunVerdicts, StoreError};
use crate::orchestration::{
    CheckExecutionRequest, RunDeadline, ScanExecutionRequest, default_evidence_db_path,
    execute_check_observed, execute_scan_observed, unique_run_id,
};

/// How long a run waits to hand its final events to a consumer that has stopped reading.
const FINAL_EVENT_PATIENCE: Duration = Duration::from_secs(5);

/// Settings of a local service.
#[derive(Debug, Clone)]
pub struct WorkbenchConfig {
    /// Directory holding `evidence.db`.
    pub evidence_dir: PathBuf,
    /// Execution budget of every run.
    pub budget: ExecutionBudget,
    /// Policy the acceptance outcome of every run is evaluated under.
    pub policy: PolicyConfig,
}

/// Why the service could not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    /// The target was refused: malformed, or private while private targets are off.
    #[error("target refused: {0}")]
    InvalidTarget(#[from] TargetError),
    /// The evidence store could not be read.
    #[error("{0}")]
    Store(#[from] StoreError),
    /// Looking for the instruments did not finish.
    #[error("the instruments could not be checked: {0}")]
    Tools(String),
    /// The export file could not be built.
    #[error("the export could not be built: {0}")]
    Export(String),
    /// A recheck was asked for something it does not do.
    #[error("{0}")]
    Recheck(String),
}

/// Findings read from a run, and whether the run holds more than were read.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FindingsRead {
    /// The findings read.
    pub findings: Vec<FindingView>,
    /// Whether at least one more finding exists.
    pub truncated: bool,
    /// Whether the run recorded which findings a waiver suppressed. When it did not, a finding
    /// without a waiver is not known to be unwaived.
    pub waivers_recorded: bool,
}

/// Subresources read from a run, and whether the run holds more than were read.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResourcesRead {
    /// The resources read, in URL order.
    pub resources: Vec<ResourceView>,
    /// Whether at least one more resource exists.
    pub truncated: bool,
}

/// A run that was started, and the events it will emit.
#[derive(Debug)]
pub struct StartedRun {
    /// The run's identifier; also its identifier in the evidence store.
    pub run: RunRef,
    /// Lifecycle changes, progress and the final event. Dropping it does not stop the run.
    pub events: mpsc::Receiver<RunEvent>,
}

#[derive(Debug)]
struct ActiveRun {
    cancel: CancellationHandle,
    events: mpsc::Sender<RunEvent>,
}

/// How a run ended, before it is reported.
enum Outcome {
    /// Recorded in the store. `degraded` means its coverage or evidence is partial.
    Recorded { degraded: bool },
    /// Stopped on request. Nothing is recorded.
    Cancelled,
    /// Finished but could not be recorded.
    NotRecorded(String),
}

/// The Workbench service over the local engine and evidence store.
#[derive(Debug, Clone)]
pub struct LocalWorkbench {
    config: Arc<WorkbenchConfig>,
    active: Arc<Mutex<HashMap<RunRef, ActiveRun>>>,
}

impl LocalWorkbench {
    /// Creates a service over `config`.
    #[must_use]
    pub fn new(config: WorkbenchConfig) -> Self {
        Self {
            config: Arc::new(config),
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn active(&self) -> MutexGuard<'_, HashMap<RunRef, ActiveRun>> {
        // A poisoned map still holds valid entries: each is inserted and removed whole.
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Starts a run and returns at once. Must be called from inside a Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::InvalidTarget`] when the target is refused, before anything runs.
    pub fn start(&self, request: RunRequest) -> Result<StartedRun, ServiceError> {
        let (url, allow_private, prefix) = match &request {
            RunRequest::Scan(r) => (r.url.as_str(), r.allow_private, "app-scan"),
            RunRequest::Check(r) => (r.url.as_str(), r.allow_private, "app-check"),
        };
        let policy = if allow_private {
            TargetPolicy::AllowPrivate
        } else {
            TargetPolicy::PublicOnly
        };
        let target = AuditTarget::parse(url, policy)?;
        let run = RunRef(unique_run_id(prefix));
        let (handle, signal) = CancellationSignal::channel();
        let (events_tx, events_rx) = mpsc::channel(DEFAULT_EVENT_CHANNEL_CAPACITY);
        self.active().insert(
            run.clone(),
            ActiveRun {
                cancel: handle,
                events: events_tx.clone(),
            },
        );

        let service = self.clone();
        let started = run.clone();
        tokio::spawn(Box::pin(async move {
            service
                .drive(&started, request, target, policy, signal, events_tx)
                .await;
            service.active().remove(&started);
        }));
        Ok(StartedRun {
            run,
            events: events_rx,
        })
    }

    /// Asks a running run to stop. Returns whether the run was running.
    ///
    /// A cancelled run records nothing, and its last event says so.
    #[must_use]
    pub fn cancel(&self, run: &RunRef) -> bool {
        let active = self.active();
        let Some(running) = active.get(run) else {
            return false;
        };
        running.cancel.cancel();
        let _ = running.events.try_send(RunEvent::Lifecycle {
            state: RunLifecycleState::Cancelling,
        });
        true
    }

    /// Lists recorded runs, newest first, with the verdicts each was recorded with.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn runs(&self, limit: usize) -> Result<Vec<RunSummaryView>, ServiceError> {
        let Some(store) = self.open_store().await? else {
            return Ok(Vec::new());
        };
        let mut summaries = Vec::new();
        for run in store.runs(limit).await? {
            let verdicts = store.run_verdicts(&run.run_id).await?;
            summaries.push(views::summary(&run, verdicts.as_ref()));
        }
        Ok(summaries)
    }

    /// Reads one recorded run, or `None` when it was never recorded.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn run(&self, run: &RunRef) -> Result<Option<RunDetailView>, ServiceError> {
        let Some(store) = self.open_store().await? else {
            return Ok(None);
        };
        let Some(stored) = store.run(run.as_str()).await? else {
            return Ok(None);
        };
        let verdicts = store.run_verdicts(run.as_str()).await?;
        let coverage = store.coverage(run.as_str()).await?;
        Ok(coverage.map(|coverage| RunDetailView {
            summary: views::summary(&stored, verdicts.as_ref()),
            coverage: views::coverage(&coverage),
            verdicts: verdicts.as_ref().map(views::verdicts),
        }))
    }

    /// The latest recorded run with its critical and high findings, or `None` when nothing was
    /// ever recorded: a product that was never audited has no overview to show.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn overview(&self) -> Result<Option<OverviewView>, ServiceError> {
        let Some(latest) = self.runs(1).await?.into_iter().next() else {
            return Ok(None);
        };
        let Some(run) = self.run(&latest.run).await? else {
            return Ok(None);
        };
        let mut serious_findings = Vec::new();
        let mut truncated = false;
        for severity in [Severity::Critical, Severity::High] {
            let found = self
                .findings(
                    &latest.run,
                    &FindingQuery {
                        page_url: None,
                        severity: Some(severity),
                        limit: OVERVIEW_FINDINGS,
                    },
                )
                .await?;
            truncated |= found.len() >= OVERVIEW_FINDINGS;
            serious_findings.extend(found);
        }
        Ok(Some(OverviewView {
            run,
            serious_findings,
            serious_findings_truncated: truncated,
        }))
    }

    /// Reads up to `limit` subresources of a run, in URL order, and says whether the run holds
    /// more.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn resources(
        &self,
        run: &RunRef,
        limit: usize,
    ) -> Result<ResourcesRead, ServiceError> {
        let Some(store) = self.open_store().await? else {
            return Ok(ResourcesRead::default());
        };
        let (found, truncated) = store.resources_up_to(run.as_str(), limit).await?;
        let mut resources = Vec::with_capacity(found.len());
        let page_limit = RESOURCE_REFERRING_PAGES.saturating_add(1);
        for observed in found {
            let mut dependents = store
                .resource_dependents(run.as_str(), &observed.url, page_limit)
                .await?;
            let referring_pages_truncated = dependents.len() > RESOURCE_REFERRING_PAGES;
            dependents.truncate(RESOURCE_REFERRING_PAGES);
            let referring_pages = dependents.into_iter().map(|d| d.page_url).collect();
            resources.push(views::resource(
                observed,
                referring_pages,
                referring_pages_truncated,
            ));
        }
        Ok(ResourcesRead {
            resources,
            truncated,
        })
    }

    /// The trend of comparable runs leading up to `run`, or `None` when it is not in the store.
    ///
    /// Only runs of the same application, from the same seed, under the same page and depth
    /// bounds share a trend. The others are counted and the reason given. At most `limit` runs
    /// are returned, the latest ones, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn trend(
        &self,
        run: &RunRef,
        limit: usize,
    ) -> Result<Option<TrendView>, ServiceError> {
        let Some(store) = self.open_store().await? else {
            return Ok(None);
        };
        let Some(anchor) = store.trend_basis(run.as_str()).await? else {
            return Ok(None);
        };
        // The store lists the newest first. The runs after the anchor in that list were recorded
        // before it, whatever their timestamps say.
        let listed = store.runs(TREND_SCAN_RUNS).await?;
        let mut earlier = Vec::new();
        for recorded in listed
            .iter()
            .skip_while(|r| r.run_id != anchor.run.run_id)
            .skip(1)
        {
            if let Some(basis) = store.trend_basis(&recorded.run_id).await? {
                earlier.push(basis);
            }
        }
        earlier.reverse();
        Ok(Some(trend::assemble(&anchor, &earlier, limit)))
    }

    /// The business summary of a recorded run, or `None` when it is not in the store (ADR 0048).
    ///
    /// The text is written from the run's verdicts, coverage and findings, and from the previous
    /// comparable run when there is one. Nothing is computed that the store did not record.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn summary(&self, run: &RunRef) -> Result<Option<SummaryView>, ServiceError> {
        let Some(detail) = self.run(run).await? else {
            return Ok(None);
        };
        let read = self.all_findings(run, EXPORT_FINDINGS).await?;
        self.summary_of(run, &detail, &read).await.map(Some)
    }

    /// The run recorded just before `run` that audited the same application the same way, or
    /// `None` when there is none or `run` is not in the store.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn previous_comparable(&self, run: &RunRef) -> Result<Option<RunRef>, ServiceError> {
        // The trend lists comparable runs oldest first with the asked run last, so with two
        // points the first one is the previous comparable run.
        Ok(match self.trend(run, 2).await? {
            Some(trend) if trend.points.len() == 2 => {
                trend.points.first().map(|point| point.run.clone())
            }
            _ => None,
        })
    }

    /// Writes the summary from a run and findings that were already read.
    async fn summary_of(
        &self,
        run: &RunRef,
        detail: &RunDetailView,
        read: &FindingsRead,
    ) -> Result<SummaryView, ServiceError> {
        let previous = match self.previous_comparable(run).await? {
            Some(earlier) => self.run(&earlier).await?,
            None => None,
        };
        Ok(summary::compose(&summary::SummaryFacts {
            detail,
            findings: &read.findings,
            findings_truncated: read.truncated,
            previous: previous.as_ref(),
        }))
    }

    /// The map of a recorded run for an agent (ADR 0050), or `None` when it is not in the store.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn agent_context(&self, run: &RunRef) -> Result<Option<String>, ServiceError> {
        let Some(detail) = self.run(run).await? else {
            return Ok(None);
        };
        let read = self.all_findings(run, EXPORT_FINDINGS).await?;
        let summary = self.summary_of(run, &detail, &read).await?;
        let page = agent::issues(
            run,
            &read.findings,
            read.truncated,
            &FindingFilter::default(),
            0,
            agent::MAX_ISSUES_PER_PAGE,
        );
        Ok(Some(export::agent_map(&detail, &read, &summary, &page)))
    }

    /// One page of the problems of a recorded run, grouped by rule, or `None` when the run is not
    /// in the store.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn issues(
        &self,
        run: &RunRef,
        filter: &FindingFilter,
        offset: usize,
        limit: usize,
    ) -> Result<Option<agent::IssuePage>, ServiceError> {
        if self.run(run).await?.is_none() {
            return Ok(None);
        }
        let read = self.all_findings(run, EXPORT_FINDINGS).await?;
        Ok(Some(agent::issues(
            run,
            &read.findings,
            read.truncated,
            filter,
            offset,
            limit,
        )))
    }

    /// Every finding of one rule of a recorded run, in full, or `None` when the run is not in the
    /// store.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn rule_findings(
        &self,
        run: &RunRef,
        rule_id: &str,
    ) -> Result<Option<agent::RuleFindings>, ServiceError> {
        if self.run(run).await?.is_none() {
            return Ok(None);
        }
        let read = self.all_findings(run, EXPORT_FINDINGS).await?;
        Ok(Some(agent::rule_findings(
            run,
            &read.findings,
            read.truncated,
            rule_id,
        )))
    }

    /// The findings of one rule on one page of a recorded run, in full, or `None` when the run is
    /// not in the store.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn finding_group(
        &self,
        run: &RunRef,
        rule_id: &str,
        page_url: &str,
    ) -> Result<Option<agent::FindingGroup>, ServiceError> {
        if self.run(run).await?.is_none() {
            return Ok(None);
        }
        let read = self.all_findings(run, EXPORT_FINDINGS).await?;
        Ok(Some(agent::finding_group(
            run,
            &read.findings,
            read.truncated,
            rule_id,
            page_url,
        )))
    }

    /// Builds an export of a recorded run, or reports `None` when the run is not in the store.
    ///
    /// Nothing is written: the file is returned as bytes with a suggested name, and the host
    /// decides where it goes. The file holds what the screens show, never a recomputation.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read, and
    /// [`ServiceError::Export`] when the file cannot be encoded.
    pub async fn export(
        &self,
        request: &ExportRequest,
    ) -> Result<Option<ExportFile>, ServiceError> {
        let Some(detail) = self.run(&request.run).await? else {
            return Ok(None);
        };
        let read = self.all_findings(&request.run, EXPORT_FINDINGS).await?;
        let summary = if request.format == ExportFormat::AgentMarkdown {
            Some(self.summary_of(&request.run, &detail, &read).await?)
        } else {
            None
        };
        export::build(request, &detail, &read, summary.as_ref()).map(Some)
    }

    /// Compares `current` with the older `baseline`, or reports `None` when either run is not in
    /// the store.
    ///
    /// Runs that audited different applications or seeds, crawled under different bounds or were
    /// recorded in the wrong order are refused with every reason, and nothing is compared. A
    /// finding the other run could not confirm is neither new nor resolved.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn compare(
        &self,
        baseline: &RunRef,
        current: &RunRef,
    ) -> Result<Option<RunComparisonView>, ServiceError> {
        let Some(store) = self.open_store().await? else {
            return Ok(None);
        };
        let Some(before) = store.comparison_basis(baseline.as_str()).await? else {
            return Ok(None);
        };
        let Some(after) = store.comparison_basis(current.as_str()).await? else {
            return Ok(None);
        };
        let mut view = comparison::compare(&before, &after);
        if let RunComparisonView::Compared(ref mut compared) = view {
            let shots = store
                .compare_run_screenshots(baseline.as_str(), current.as_str(), 128)
                .await?;
            compared.screenshot_diffs = views::screenshot_diffs(&shots);
        }
        Ok(Some(view))
    }

    /// Reads ranked coverage gaps, `AuthBoundary` counts and blast-radius metrics from the
    /// persisted `AssetGraph` for `application`, or `None` when no graph nodes exist yet.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn topology_risk(
        &self,
        application: &str,
    ) -> Result<Option<nzw_contracts::workbench::TopologyRiskSummaryView>, ServiceError> {
        let Some(store) = self.open_store().await? else {
            return Ok(None);
        };
        let graph = store.load_asset_graph(application, 2_000).await?;
        if graph.nodes.is_empty() {
            return Ok(None);
        }
        Ok(Some(views::topology_risk(&graph)))
    }

    /// Re-audits `url` deterministically against the newest stored baseline that persisted
    /// `evaluated_rules` (`SCHEMA_VERSION >= 18`), updates `finding_lifecycle` records when
    /// HTTP acquisition succeeds, and returns a compact summary for UI display.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::InvalidTarget`] when `url` violates the target policy,
    /// [`ServiceError::Store`] when the store cannot be read/written, or
    /// [`ServiceError::Recheck`] when no suitable baseline exists or HTTP collection fails.
    pub async fn verify_latest(
        &self,
        url: &str,
        allow_private: bool,
    ) -> Result<nzw_contracts::workbench::VerifyLatestResultView, ServiceError> {
        let policy = if allow_private {
            TargetPolicy::AllowPrivate
        } else {
            TargetPolicy::PublicOnly
        };
        let target = AuditTarget::parse(url, policy)?;
        let Some(store) = self.open_store().await? else {
            return Err(ServiceError::Recheck(
                "No evidence store found yet; run an audit first.".to_owned(),
            ));
        };
        let Some(baseline) = store.latest_audit_baseline(target.as_str()).await? else {
            return Err(ServiceError::Recheck(
                "No stored baseline with evaluated_rules found for this URL; run a fresh audit first."
                    .to_owned(),
            ));
        };
        let store_path = default_evidence_db_path(Some(&self.config.evidence_dir));
        let expected_versions = snapshot_lifecycle_versions(&store_path, target.host())
            .await
            .map_err(ServiceError::Recheck)?;
        let mut requested_instruments = std::collections::BTreeSet::new();
        for rule in &baseline.evaluated_rules {
            if rule.starts_with("browser.") || rule.starts_with("a11y.rendered.") {
                requested_instruments.insert(crate::adapters::DiagnosticInstrument::Browser);
            } else if rule.starts_with("a11y.axe.") {
                requested_instruments.insert(crate::adapters::DiagnosticInstrument::Axe);
            } else if rule.starts_with("perf.lighthouse.") {
                requested_instruments.insert(crate::adapters::DiagnosticInstrument::Lighthouse);
            }
        }
        let current =
            crate::orchestration::execute_check(&crate::orchestration::CheckExecutionRequest {
                target: target.clone(),
                budget: self.config.budget,
                policy,
                caa_doh_endpoint: None,
                requested_instruments,
                auto_instruments: false,
                check_external: false,
                user_agent_comparison: false,
            })
            .await;
        if matches!(current.http, crate::domain::CollectorOutcome::Failed { .. }) {
            return Err(ServiceError::Recheck(
                "HTTP collection failed during verification; existing lifecycle states were left unchanged."
                    .to_owned(),
            ));
        }
        let diff = crate::persistence::diff_against_stored_baseline(&baseline, &current);
        let now_unix_secs = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
        .unwrap_or(i64::MAX);
        let updates = persist_verification_lifecycles(
            &store_path,
            target.host(),
            &diff,
            &expected_versions,
            now_unix_secs,
        )
        .await
        .map_err(ServiceError::Recheck)?;
        Ok(nzw_contracts::workbench::VerifyLatestResultView {
            baseline_run_id: baseline.run_id,
            target_url: target.as_str().to_owned(),
            resolved: diff.summary.resolved_count,
            persisting: diff.summary.persisting_count,
            new: diff.summary.new_count,
            unverified: diff.summary.unverified_count,
            lifecycle_updates: updates.len(),
        })
    }
}

/// Captures current persisted `evidence_version` values for an application before starting
/// network collection, so `persist_verification_lifecycles` can detect concurrent mutations.
///
/// # Errors
///
/// Returns a human-readable error string if an existing evidence store cannot be opened or read.
pub async fn snapshot_lifecycle_versions(
    store_path: &std::path::Path,
    application: &str,
) -> Result<std::collections::BTreeMap<String, u64>, String> {
    if !store_path.exists() {
        return Ok(std::collections::BTreeMap::new());
    }
    let store = EvidenceStore::open(store_path)
        .await
        .map_err(|err| format!("failed to open evidence store: {err}"))?;
    let records = store
        .list_finding_lifecycles(application, 4_096)
        .await
        .map_err(|err| format!("failed to read lifecycle versions: {err}"))?;
    Ok(records
        .into_iter()
        .map(|rec| (rec.finding_id.0, rec.evidence_version))
        .collect())
}

/// Applies verification outcomes from `diff` to persisted `finding_lifecycle` records using the
/// `expected_versions` snapshot taken before verification collection began.
///
/// Shared between `nzw verify` CLI and `LocalWorkbench::verify_latest` so both enforce the exact
/// same optimistic `evidence_version` guard and immutable history invariants.
///
/// # Errors
///
/// Returns a human-readable error string when opening, reading, version-checking, transitioning
/// or saving fails.
pub async fn persist_verification_lifecycles(
    store_path: &std::path::Path,
    application: &str,
    diff: &crate::persistence::RegressionReport,
    expected_versions: &std::collections::BTreeMap<String, u64>,
    recorded_at_unix_secs: i64,
) -> Result<Vec<crate::remediation::LifecycleRecord>, String> {
    use crate::investigation::clean_room::{
        VerificationOutcome, VerificationSource, VerificationVerdict,
    };
    use crate::remediation::{LifecycleRecord, apply_verification_outcome};

    let store = EvidenceStore::open(store_path)
        .await
        .map_err(|err| format!("failed to open evidence store: {err}"))?;

    let mut updates: Vec<(&crate::domain::Finding, VerificationVerdict, &str)> = Vec::new();
    for f in &diff.resolved_findings {
        updates.push((
            f,
            VerificationVerdict::Gone,
            "resolved in deterministic nzw verify replay",
        ));
    }
    for f in diff
        .persisting_findings
        .iter()
        .chain(diff.changed_findings.iter())
        .chain(diff.worsened_findings.iter())
        .chain(diff.improved_findings.iter())
        .chain(diff.reintroduced_findings.iter())
    {
        updates.push((
            f,
            VerificationVerdict::Reproduced,
            "still reproduced in deterministic nzw verify replay",
        ));
    }
    for f in &diff.unverified_findings {
        updates.push((
            f,
            VerificationVerdict::NotEstablished,
            "rule skipped, unavailable, or coverage incomplete during nzw verify",
        ));
    }

    let mut seen = std::collections::HashSet::new();
    let mut persisted = Vec::new();
    for (finding, verdict, reason) in updates {
        let fid = finding.fingerprint.0.trim();
        if fid.is_empty() || !seen.insert(fid) {
            continue;
        }
        let mut record = store
            .load_finding_lifecycle(application, fid)
            .await
            .map_err(|err| format!("failed to load lifecycle for {fid}: {err}"))?
            .unwrap_or_else(|| LifecycleRecord::new(finding.fingerprint.clone(), 1));
        let expected_version = expected_versions.get(fid).copied().unwrap_or(1);
        let current_version = record.evidence_version;
        let outcome = VerificationOutcome {
            verdict,
            source: VerificationSource::DeterministicReplay,
            reason: reason.to_owned(),
            marker_verified: false,
            fresh_evidence_refs: finding.evidence_refs.clone(),
        };
        apply_verification_outcome(&mut record, &outcome, expected_version, current_version)
            .map_err(|err| format!("failed to apply verification outcome for {fid}: {err}"))?;
        store
            .save_finding_lifecycle(application, &record, recorded_at_unix_secs)
            .await
            .map_err(|err| format!("failed to persist lifecycle for {fid}: {err}"))?;
        persisted.push(record);
    }
    Ok(persisted)
}

impl LocalWorkbench {
    /// Which instruments the engine drives can be used on this machine, in presentation order.
    ///
    /// The answer is the doctor's, so it agrees with `nzw doctor` and the terminal workbench. The
    /// instruments are run with `--version`, so the check happens off the async threads.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Tools`] when the check itself panics or is cancelled.
    pub async fn tools(&self) -> Result<Vec<ToolView>, ServiceError> {
        tokio::task::spawn_blocking(crate::doctor::instrument_checks)
            .await
            .map(|checks| checks.iter().map(views::tool).collect())
            .map_err(|error| ServiceError::Tools(error.to_string()))
    }

    /// Lists findings of a recorded run, with the evidence references recorded with them.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn findings(
        &self,
        run: &RunRef,
        query: &FindingQuery,
    ) -> Result<Vec<FindingView>, ServiceError> {
        let Some(store) = self.open_store().await? else {
            return Ok(Vec::new());
        };
        let found = store
            .findings(
                run.as_str(),
                query.page_url.as_deref(),
                query.severity,
                query.limit,
            )
            .await?;
        let waivers = Self::waivers(&store, run).await?;
        let lifecycles = Self::lifecycles(&store, run).await?;
        Ok(found
            .into_iter()
            .map(|stored| views::finding(stored, &waivers, &lifecycles))
            .collect())
    }

    async fn waivers(store: &EvidenceStore, run: &RunRef) -> Result<views::Waivers, ServiceError> {
        let verdicts = store.run_verdicts(run.as_str()).await?;
        Ok(views::Waivers::of(
            verdicts.as_ref().and_then(|v| v.acceptance.as_ref()),
        ))
    }

    async fn lifecycles(
        store: &EvidenceStore,
        run: &RunRef,
    ) -> Result<
        std::collections::HashMap<String, nzw_contracts::finding::FindingLifecycleStatus>,
        ServiceError,
    > {
        let Some(stored_run) = store.run(run.as_str()).await? else {
            return Ok(std::collections::HashMap::new());
        };
        let records = store
            .list_finding_lifecycles(&stored_run.application, 2_000)
            .await?;
        Ok(records
            .into_iter()
            .map(|record| (record.finding_id.0, views::lifecycle_status(record.state)))
            .collect())
    }

    /// Reads up to `limit` findings of a run, in the order page, then position, and says whether
    /// the run holds more.
    ///
    /// One store read returns a bounded window, so the store reads successive windows. A run is
    /// never shown as complete when it was cut: `truncated` is set when at least one more
    /// finding exists.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Store`] when the store cannot be read.
    pub async fn all_findings(
        &self,
        run: &RunRef,
        limit: usize,
    ) -> Result<FindingsRead, ServiceError> {
        let Some(store) = self.open_store().await? else {
            return Ok(FindingsRead::default());
        };
        let (found, truncated) = store.findings_up_to(run.as_str(), limit).await?;
        let waivers = Self::waivers(&store, run).await?;
        let lifecycles = Self::lifecycles(&store, run).await?;
        Ok(FindingsRead {
            findings: found
                .into_iter()
                .map(|stored| views::finding(stored, &waivers, &lifecycles))
                .collect(),
            truncated,
            waivers_recorded: waivers.recorded,
        })
    }

    /// Opens the store, or reports `None` when nothing was ever recorded, so reading never
    /// creates a database.
    async fn open_store(&self) -> Result<Option<EvidenceStore>, ServiceError> {
        let path = default_evidence_db_path(Some(&self.config.evidence_dir));
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(EvidenceStore::open(&path).await?))
    }

    async fn drive(
        &self,
        run: &RunRef,
        request: RunRequest,
        target: AuditTarget,
        policy: TargetPolicy,
        signal: CancellationSignal,
        events: mpsc::Sender<RunEvent>,
    ) {
        let state = RunLifecycleState::Idle.on(LifecycleEvent::Started);
        deliver(&events, RunEvent::Lifecycle { state }).await;
        let outcome = match request {
            RunRequest::Scan(scan) => {
                Box::pin(self.scan(run, &scan, target, policy, &signal, &events)).await
            }
            RunRequest::Check(_) => {
                Box::pin(self.check(run, target, policy, &signal, &events)).await
            }
        };

        let (final_state, recorded, error) = match outcome {
            Outcome::Cancelled => (
                state.on(LifecycleEvent::CancellationSettled { escalated: false }),
                None,
                None,
            ),
            Outcome::NotRecorded(reason) => (
                state.on(LifecycleEvent::PartiallyCompleted),
                None,
                Some(reason),
            ),
            Outcome::Recorded { degraded } => match self.recorded_summary(run).await {
                Ok(summary) => (
                    state.on(LifecycleEvent::Finished { degraded }),
                    summary,
                    None,
                ),
                Err(error) => (
                    state.on(LifecycleEvent::PartiallyCompleted),
                    None,
                    Some(error.to_string()),
                ),
            },
        };
        deliver(&events, RunEvent::Lifecycle { state: final_state }).await;
        deliver(
            &events,
            RunEvent::Finished {
                run: recorded,
                error,
            },
        )
        .await;
    }

    /// What the store now holds for a run this service just recorded.
    async fn recorded_summary(&self, run: &RunRef) -> Result<Option<RunSummaryView>, ServiceError> {
        Ok(self.run(run).await?.map(|detail| detail.summary))
    }

    async fn scan(
        &self,
        run: &RunRef,
        request: &ScanRequest,
        target: AuditTarget,
        policy: TargetPolicy,
        signal: &CancellationSignal,
        events: &mpsc::Sender<RunEvent>,
    ) -> Outcome {
        let max_pages = request.max_pages.max(1);
        let budget = self.config.budget;
        let scan_request = ScanExecutionRequest {
            target: target.clone(),
            crawl_budget: CrawlBudget {
                max_pages,
                max_depth: request.max_depth,
                max_duration: budget.audit_timeout,
            },
            exec_budget: budget,
            policy,
            strategy: CrawlStrategy::Http,
            rule_selection: crate::analysis::RuleSelection::default(),
            use_cache: true,
            auto_instruments: false,
            browser_sample: 0,
            check_external: false,
            evidence_dir: self.config.evidence_dir.clone(),
        };
        let progress = events.clone();
        let observer = move |event: CrawlProgressEvent| match event {
            CrawlProgressEvent::PageCompleted {
                url,
                completed_pages,
                ..
            } => {
                let _ = progress.try_send(RunEvent::Progress {
                    completed: completed_pages,
                    total: Some(max_pages),
                    detail: url,
                });
            }
            CrawlProgressEvent::InternalError { message } => {
                let _ = progress.try_send(RunEvent::Warning { message });
            }
            CrawlProgressEvent::Discovered { .. } => {}
        };
        let scan = Box::pin(execute_scan_observed(&scan_request, &observer, signal)).await;
        if scan.cancelled || signal.is_cancelled() {
            return Outcome::Cancelled;
        }

        let acceptance = evaluate_crawl_policy(
            &scan.summary,
            &self.config.policy,
            scan.deadline_exceeded,
            None,
        );
        let stored = crate::orchestration::persist_crawl_run_if_not_cancelled(
            &default_evidence_db_path(Some(&self.config.evidence_dir)),
            run.as_str(),
            target.as_str(),
            &scan.summary,
            unix_now_secs(),
            Some(RunVerdicts {
                assessment: &scan.quality_assessment,
                acceptance: Some(&acceptance),
            }),
            Some(scan.audit_deadline),
            Some(signal),
        )
        .await;
        match stored {
            Ok(()) => Outcome::Recorded {
                degraded: !scan.summary.coverage.complete,
            },
            Err(crate::orchestration::PersistError::Store(
                crate::evidence_store::StoreError::Cancelled,
            )) => Outcome::Cancelled,
            Err(error) => Outcome::NotRecorded(format!("the scan was not recorded: {error}")),
        }
    }

    async fn check(
        &self,
        run: &RunRef,
        target: AuditTarget,
        policy: TargetPolicy,
        signal: &CancellationSignal,
        events: &mpsc::Sender<RunEvent>,
    ) -> Outcome {
        // One absolute deadline covers the audit and its recording, as in `nzw check`.
        let deadline = RunDeadline::start(self.config.budget.audit_timeout);
        let check_request = CheckExecutionRequest {
            target,
            budget: ExecutionBudget {
                audit_timeout: deadline.work_budget(),
                ..self.config.budget
            },
            policy,
            caa_doh_endpoint: None,
            requested_instruments: std::collections::BTreeSet::new(),
            auto_instruments: false,
            check_external: false,
            user_agent_comparison: false,
        };
        let (sink, mut diagnostic) = diagnostic_event_channel(RunId::new(run.as_str()));
        let forward = events.clone();
        let forwarder = tokio::spawn(async move {
            let mut completed = 0_usize;
            while let Some(event) = diagnostic.recv().await {
                if let Some(mapped) = map_diagnostic(&event.payload, &mut completed) {
                    let _ = forward.try_send(mapped);
                }
            }
        });
        let execution = Box::pin(execute_check_observed(&check_request, &sink, signal)).await;
        drop(sink);
        let _ = forwarder.await;
        if execution.cancelled || signal.is_cancelled() {
            return Outcome::Cancelled;
        }

        let report = execution.report;
        let assessment = assess_audit_report(&report);
        let acceptance = evaluate_policy(&report, &self.config.policy);
        let stored = crate::orchestration::persist_audit_run_if_not_cancelled(
            &default_evidence_db_path(Some(&self.config.evidence_dir)),
            run.as_str(),
            &report,
            Some(RunVerdicts {
                assessment: &assessment,
                acceptance: Some(&acceptance),
            }),
            deadline.absolute(),
            Some(signal),
        )
        .await;
        match stored {
            Ok(()) => Outcome::Recorded {
                degraded: !matches!(
                    report.http,
                    crate::domain::CollectorOutcome::Captured { .. }
                ),
            },
            Err(crate::orchestration::PersistError::Store(
                crate::evidence_store::StoreError::Cancelled,
            )) => Outcome::Cancelled,
            Err(error) => Outcome::NotRecorded(format!("the check was not recorded: {error}")),
        }
    }
}

/// Hands a lifecycle or final event to the consumer, waiting a little for a slow one and then
/// giving up, so a consumer that stopped reading cannot hold a run open forever.
async fn deliver(events: &mpsc::Sender<RunEvent>, event: RunEvent) {
    let _ = tokio::time::timeout(FINAL_EVENT_PATIENCE, events.send(event)).await;
}

/// The engine events an operator following a check cares about.
fn map_diagnostic(payload: &DiagnosticEventPayload, completed: &mut usize) -> Option<RunEvent> {
    let mut progress = |detail: String| {
        *completed += 1;
        Some(RunEvent::Progress {
            completed: *completed,
            total: None,
            detail,
        })
    };
    match payload {
        DiagnosticEventPayload::CollectionCompleted {
            collector, partial, ..
        } => progress(format!(
            "{} {}",
            collector.label(),
            if *partial { "partial" } else { "captured" }
        )),
        DiagnosticEventPayload::CollectionSkipped { collector, reason } => {
            progress(format!("{} skipped: {reason}", collector.label()))
        }
        DiagnosticEventPayload::CollectionUnavailable { collector, reason } => {
            progress(format!("{} unavailable: {reason}", collector.label()))
        }
        DiagnosticEventPayload::CollectionFailed { collector, error } => Some(RunEvent::Warning {
            message: format!("{} failed: {error}", collector.label()),
        }),
        DiagnosticEventPayload::Warning { message } => Some(RunEvent::Warning {
            message: message.clone(),
        }),
        _ => None,
    }
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
