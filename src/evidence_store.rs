//! Durable application-wide evidence store.
//!
//! Reconnaissance produces more observations than any single page-level
//! [`crate::domain::EvidenceSnapshot`] can hold: every discovered page, every
//! acquired subresource, every systemic cluster and every coverage counter of a
//! crawl run. This module persists those observations locally so that later
//! analysis, application-wide queries and historical comparison work from
//! retained evidence instead of a fresh network acquisition.
//!
//! # Contracts
//!
//! - **Local only.** The store is a Turso Database file on disk; there is no
//!   service, no remote endpoint and no synchronisation channel.
//! - **Typed facade.** Every public method takes or returns crate types. No
//!   `turso` type appears in a signature, so the engine can be replaced inside
//!   this file without touching a caller.
//! - **Idempotent writes.** Observation identities are stable (run, page URL,
//!   resource URL, issue id), so a retried transaction cannot duplicate a row.
//! - **Bounded writes.** Write concurrency is capped independently of crawl
//!   concurrency, transactions stay short, and conflicts are retried a bounded
//!   number of times before the failure is reported.
//! - **No fabricated accounting.** Coverage counters are copied from the crawl
//!   that produced them and read back unchanged. A missing run is `None`, never
//!   a zeroed record.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use turso::{Builder, Database};

use crate::brigade::DwarfId;
use crate::discovery::{
    CrawlSummary, PageCrawlStatus, PageType, ResourceKind, ResourceObservation, ResourceStatus,
    RobotsOutcome, SystemicClassification,
};
use crate::domain::{Confidence, EvidenceRef, EvidenceSource, Severity};

/// Schema version this build creates and understands.
///
/// Migrations are forward-only: a store written by a newer build is refused
/// rather than partially understood.
pub const SCHEMA_VERSION: i64 = 8;

/// Maximum number of simultaneous write connections.
///
/// Deliberately independent of crawl concurrency: the acquisition pool can be
/// wide while the store keeps transaction pressure bounded.
const MAX_WRITE_CONNECTIONS: usize = 4;

/// Maximum attempts for one write batch before a conflict is reported.
const MAX_WRITE_ATTEMPTS: u32 = 8;

/// Maximum rows a single read operation may return.
const MAX_READ_ROWS: usize = 256;

/// Failures produced by the evidence store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The database engine rejected an operation.
    #[error("evidence database error: {0}")]
    Database(String),
    /// The file was written by a build with a newer schema.
    #[error(
        "evidence schema version {found} is newer than the supported version {supported}; this build cannot read the store"
    )]
    SchemaTooNew {
        /// Version found in the file.
        found: i64,
        /// Highest version this build understands.
        supported: i64,
    },
    /// A run identifier was recorded twice.
    #[error("evidence run `{run_id}` has already been recorded")]
    DuplicateRun {
        /// Offending run identifier.
        run_id: String,
    },
    /// A write batch kept conflicting for the whole retry budget.
    #[error("evidence write conflicted after {attempts} attempts")]
    WriteConflict {
        /// Number of attempts made.
        attempts: u32,
    },
    /// The store path could not be prepared.
    #[error("evidence store path is not usable: {0}")]
    Path(String),
}

impl From<turso::Error> for StoreError {
    fn from(error: turso::Error) -> Self {
        Self::Database(error.to_string())
    }
}

/// One crawl run offered to the store.
#[derive(Debug, Clone, Copy)]
pub struct CrawlRecord<'a> {
    /// Stable run identifier, unique per recorded crawl.
    pub run_id: &'a str,
    /// Application identity the run belongs to, usually the seed origin.
    pub application: &'a str,
    /// Crawl output being persisted.
    pub summary: &'a CrawlSummary,
    /// When the observations were recorded, in Unix seconds.
    pub recorded_at_unix_secs: u64,
}

/// Coverage counters read back from the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredCoverage {
    /// URLs observed during discovery.
    pub discovered_urls: usize,
    /// URLs handed to an acquisition worker.
    pub fetched_urls: usize,
    /// URLs whose HTML was analysed.
    pub analysed_urls: usize,
    /// URLs whose acquisition failed.
    pub failed_urls: usize,
    /// URLs left unacquired because a bound was reached.
    pub skipped_budget_urls: usize,
    /// URLs whose acquisition was cancelled at the deadline.
    pub cancelled_urls: usize,
    /// URLs refused by robots exclusion rules.
    pub robots_blocked_urls: usize,
    /// Link discoveries rejected by a full frontier.
    pub queue_rejections: usize,
    /// Repeat discoveries of an already-known URL.
    pub duplicate_offers: usize,
    /// Whether the crawl acquired every URL it discovered.
    pub complete: bool,
    /// Whether the crawl terminated early on its budget.
    pub budget_exhausted: bool,
    /// How robots rules were obtained for the seed origin.
    pub robots: RobotsOutcome,
    /// Subresource accounting for the run.
    pub resources: StoredResourceCoverage,
}

/// Subresource counters read back from the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredResourceCoverage {
    /// Distinct subresources discovered.
    pub discovered_resources: usize,
    /// Subresources successfully acquired.
    pub fetched_resources: usize,
    /// Subresources that failed acquisition.
    pub failed_resources: usize,
    /// Subresources left unacquired because a bound was reached.
    pub skipped_resources: usize,
    /// Subresources cancelled at the deadline.
    pub cancelled_resources: usize,
    /// Subresources whose body was cut at the byte cap.
    pub truncated_resources: usize,
    /// Cross-origin references counted but not fetched.
    pub external_refused: usize,
    /// Configured subresource bound.
    pub max_resources: usize,
}

/// One page that references a shared subresource.
///
/// The dependent relationship is a discovery fact. It survives a failed or skipped resource
/// acquisition, because the page depends on the resource either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDependent {
    /// Page URL that references the resource.
    pub page_url: String,
    /// Resource family the page referenced.
    pub kind: ResourceKind,
}

/// One finding retained for a crawled page, together with the evidence it cites.
///
/// The evidence references are read back as the same [`EvidenceRef`] values that
/// produced them, so a stored finding can be navigated to its observation without
/// a second acquisition.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StoredFinding {
    /// Page the finding was raised for.
    pub page_url: String,
    /// Position of the finding within its page, stable within the stored run.
    pub finding_index: usize,
    /// Stable rule identifier.
    pub rule_id: String,
    /// Specialist that raised the finding.
    pub dwarf_id: DwarfId,
    /// Impact severity reported by the rule.
    pub severity: Severity,
    /// Confidence reported by the rule.
    pub confidence: Confidence,
    /// Headline of the finding.
    pub title: String,
    /// Explanation grounded in the observed evidence.
    pub summary: String,
    /// Optional remediation guidance.
    pub remediation: Option<String>,
    /// Evidence references recorded with the finding.
    pub evidence_refs: Vec<EvidenceRef>,
}

/// Verdict totals of one specialist for a run.
///
/// Each outcome is stored separately: a single total cannot distinguish a rule
/// that passed from a rule that was never evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredDwarfTotal {
    /// Specialist that produced the verdicts.
    pub dwarf_id: DwarfId,
    /// Checks that produced any verdict.
    pub checks_evaluated: usize,
    /// Checks that passed.
    pub checks_passed: usize,
    /// Checks that failed.
    pub checks_failed: usize,
    /// Checks deliberately not evaluated.
    pub checks_skipped: usize,
    /// Checks that could not be evaluated for lack of evidence.
    pub checks_unavailable: usize,
    /// Findings raised by this specialist.
    pub findings_count: usize,
}

/// Summary row for one recorded run.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StoredRun {
    /// Run identifier.
    pub run_id: String,
    /// Application identity.
    pub application: String,
    /// Seed URL of the crawl.
    pub seed_url: String,
    /// When the run was recorded, in Unix seconds.
    pub recorded_at_unix_secs: u64,
    /// Whether the crawl was complete.
    pub complete: bool,
    /// Discovered URL count, so a listing can state its own scale.
    pub discovered_urls: usize,
}

/// Page row read back from the store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StoredPage {
    /// Normalised page URL.
    pub url: String,
    /// Hop depth from the seed.
    pub depth: usize,
    /// Inferred page type.
    pub page_type: PageType,
    /// Explicit crawl outcome.
    pub status: PageCrawlStatus,
}

/// Systemic cluster row read back from the store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StoredSystemicIssue {
    /// Cluster identifier.
    pub issue_id: String,
    /// Recurring rule identifier.
    pub rule_id: String,
    /// Number of affected URLs in the cluster.
    pub affected_urls: usize,
    /// Classification label recorded by the crawler.
    pub classification: String,
    /// Human-readable cluster summary.
    pub summary: String,
}

/// Handle to the local evidence database.
///
/// Cloning is cheap: the underlying database is shared and each operation takes
/// its own connection. Write concurrency is bounded by an internal semaphore,
/// so callers may submit concurrent writes without controlling that limit.
#[derive(Debug, Clone)]
pub struct EvidenceStore {
    database: Database,
    write_slots: Arc<Semaphore>,
    path: Option<PathBuf>,
}

impl EvidenceStore {
    /// Opens or creates the store at `path`, applying forward-only migrations.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::SchemaTooNew`] when the file was written by a newer
    /// build, and [`StoreError::Path`] when the parent directory cannot be used.
    pub async fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|error| StoreError::Path(error.to_string()))?;
        }
        let location = path
            .to_str()
            .ok_or_else(|| StoreError::Path("path is not valid UTF-8".to_owned()))?;
        let database = Builder::new_local(location)
            .build()
            .await
            .map_err(StoreError::from)?;
        initialise(&database).await?;
        Ok(Self {
            database,
            write_slots: Arc::new(Semaphore::new(MAX_WRITE_CONNECTIONS)),
            path: Some(path.to_path_buf()),
        })
    }

    /// Opens an additional connection, used by tests that manipulate pragmas.
    #[cfg(test)]
    fn connection_for_test(&self) -> Result<turso::Connection, StoreError> {
        Ok(self.database.connect()?)
    }

    /// Stores a checkpoint row whose frontier JSON cannot be decoded, so tests can prove
    /// that callers surface load failures instead of treating them as "no checkpoint".
    #[cfg(test)]
    pub(crate) async fn insert_corrupt_checkpoint_for_test(
        &self,
        application: &str,
    ) -> Result<(), StoreError> {
        let connection = self.database.connect()?;
        connection
            .execute(
                "CREATE TABLE IF NOT EXISTS crawl_checkpoints (
                    application TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    frontier_json TEXT NOT NULL,
                    visited_urls_json TEXT NOT NULL,
                    updated_at_unix_secs INTEGER NOT NULL
                )",
                (),
            )
            .await?;
        connection
            .execute(
                "INSERT OR REPLACE INTO crawl_checkpoints VALUES (?1, 'run', 'not json', '[]', 0)",
                [application],
            )
            .await?;
        Ok(())
    }

    /// Location of the store file, when it was opened from disk.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Current schema version of the open store.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the pragma cannot be read.
    pub async fn schema_version(&self) -> Result<i64, StoreError> {
        let connection = self.database.connect()?;
        read_user_version(&connection).await
    }

    /// Persists one crawl run and all observations it produced.
    ///
    /// The run row, page rows, resource rows and systemic clusters are written
    /// in a single transaction. Either all of them are readable afterwards, or
    /// none is: a finding must never reference evidence that was not committed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DuplicateRun`] when `run_id` already exists, and
    /// [`StoreError::WriteConflict`] when the retry budget is exhausted.
    pub async fn record_crawl(&self, record: CrawlRecord<'_>) -> Result<(), StoreError> {
        let _slot = self
            .write_slots
            .acquire()
            .await
            .map_err(|_| StoreError::Database("write slot unavailable".to_owned()))?;
        let connection = self.database.connect()?;

        let mut attempt = 0;
        loop {
            attempt += 1;
            match self.write_once(&connection, record).await {
                Ok(()) => return Ok(()),
                Err(WriteFailure::DuplicateRun) => {
                    return Err(StoreError::DuplicateRun {
                        run_id: record.run_id.to_owned(),
                    });
                }
                Err(WriteFailure::Retryable) if attempt < MAX_WRITE_ATTEMPTS => {
                    let backoff = Duration::from_millis(u64::from(1u32 << attempt.min(5)));
                    tokio::time::sleep(backoff).await;
                }
                Err(WriteFailure::Retryable) => {
                    return Err(StoreError::WriteConflict { attempts: attempt });
                }
                Err(WriteFailure::Permanent(error)) => return Err(error),
            }
        }
    }

    /// Persists a single-target [`crate::analysis::AuditReport`] as a one-page
    /// run in the shared evidence store.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `report.target` cannot be parsed or if writing
    /// to the database fails.
    pub async fn record_audit_report(
        &self,
        run_id: &str,
        application: &str,
        report: &crate::analysis::AuditReport,
        recorded_at_unix_secs: u64,
    ) -> Result<(), StoreError> {
        let summary = audit_report_to_summary(report);
        self.record_crawl(CrawlRecord {
            run_id,
            application,
            summary: &summary,
            recorded_at_unix_secs,
        })
        .await
    }
}

fn audit_report_to_summary(
    report: &crate::analysis::AuditReport,
) -> crate::discovery::CrawlSummary {
    use crate::discovery::{
        CrawlCoverage, CrawlSummary, DiscoveredPage, PageCrawlStatus, PageDiagnostics, PageType,
        ResourceCoverage, RobotsOutcome,
    };
    use crate::domain::CollectorOutcome;

    let seed = report.target.clone();

    let (page_status, http_status, analysed_urls, failed_urls) = match &report.http {
        CollectorOutcome::Captured { data } => {
            (PageCrawlStatus::Investigated, Some(data.status_code), 1, 0)
        }
        CollectorOutcome::Partial { data, .. } => (
            PageCrawlStatus::PartiallyInvestigated,
            Some(data.status_code),
            1,
            0,
        ),
        CollectorOutcome::Failed { .. } | CollectorOutcome::Skipped { .. } => {
            (PageCrawlStatus::Unreachable, None, 0, 1)
        }
    };

    let (
        findings,
        analysis_totals,
        (checks_passed, checks_failed, checks_skipped, checks_unavailable),
    ) = collect_analyser_totals(&report.analysers);

    CrawlSummary {
        seed: seed.clone(),
        pages: vec![DiscoveredPage {
            url: seed.clone(),
            page_type: PageType::Homepage,
            depth: 0,
            status: page_status,
        }],
        page_diagnostics: vec![PageDiagnostics {
            url: seed.as_str().to_owned(),
            http_status,
            page_type: PageType::Homepage,
            status: page_status,
            checks_passed,
            checks_failed,
            checks_skipped,
            checks_unavailable,
            findings,
            external_links: Vec::new(),
        }],
        analysis_totals,
        page_validators: Vec::new(),
        coverage: CrawlCoverage {
            discovered_urls: 1,
            fetched_urls: 1,
            analysed_urls,
            failed_urls,
            skipped_budget_urls: 0,
            cancelled_urls: 0,
            robots_blocked_urls: 0,
            reused_evidence_urls: 0,
            unknown_urls: 0,
            robots: RobotsOutcome::Absent,
            queue_rejections: 0,
            duplicate_offers: 0,
            max_pages: 1,
            max_depth: 0,
            complete: analysed_urls == 1,
            resources: ResourceCoverage::default(),
        },
        resources: Vec::new(),
        page_resources: Vec::new(),
        systemic_issues: Vec::new(),
        budget_exhausted: false,
        graph_results: Vec::new(),
    }
}

fn collect_analyser_totals(
    analysers: &[crate::domain::AnalyserResult],
) -> (
    Vec<crate::discovery::PageFinding>,
    Vec<crate::discovery::DwarfAnalysisTotal>,
    (usize, usize, usize, usize),
) {
    use crate::discovery::{DwarfAnalysisTotal, PageFinding};
    use crate::domain::CheckStatus;

    let mut findings = Vec::new();
    let mut totals = Vec::new();
    let (mut passed, mut failed, mut skipped, mut unavailable) = (0usize, 0usize, 0usize, 0usize);

    for analyser in analysers {
        let (mut dp, mut df, mut ds, mut du) = (0usize, 0usize, 0usize, 0usize);
        for check in &analyser.checks {
            match check {
                CheckStatus::Passed { .. } => dp = dp.saturating_add(1),
                CheckStatus::Failed { .. } => df = df.saturating_add(1),
                CheckStatus::Skipped { .. } => ds = ds.saturating_add(1),
                CheckStatus::Unavailable { .. } => du = du.saturating_add(1),
            }
        }
        passed = passed.saturating_add(dp);
        failed = failed.saturating_add(df);
        skipped = skipped.saturating_add(ds);
        unavailable = unavailable.saturating_add(du);
        totals.push(DwarfAnalysisTotal {
            dwarf_id: analyser.dwarf_id,
            checks_evaluated: dp + df,
            checks_passed: dp,
            checks_failed: df,
            checks_skipped: ds,
            checks_unavailable: du,
            findings_count: analyser.findings.len(),
        });
        for f in &analyser.findings {
            findings.push(PageFinding {
                rule_id: f.rule_id.clone(),
                dwarf_id: analyser.dwarf_id,
                severity: f.severity,
                confidence: f.confidence,
                title: f.title.clone(),
                summary: f.summary.clone(),
                remediation: f.remediation.clone(),
                evidence_refs: f.evidence_refs.clone(),
            });
        }
    }

    (findings, totals, (passed, failed, skipped, unavailable))
}

impl EvidenceStore {
    async fn write_once(
        &self,
        connection: &turso::Connection,
        record: CrawlRecord<'_>,
    ) -> Result<(), WriteFailure> {
        connection
            .execute("BEGIN CONCURRENT", ())
            .await
            .map_err(classify)?;

        let outcome = self.insert_run(connection, record).await;
        match outcome {
            Ok(()) => {}
            Err(failure) => {
                rollback(connection).await;
                return Err(failure);
            }
        }

        if let Err(failure) = self.insert_observations(connection, record).await {
            rollback(connection).await;
            return Err(failure);
        }

        match connection.execute("COMMIT", ()).await {
            Ok(_) => Ok(()),
            Err(error) => {
                rollback(connection).await;
                Err(classify(error))
            }
        }
    }

    async fn insert_run(
        &self,
        connection: &turso::Connection,
        record: CrawlRecord<'_>,
    ) -> Result<(), WriteFailure> {
        let mut rows = connection
            .query("SELECT 1 FROM runs WHERE run_id = ?1", (record.run_id,))
            .await
            .map_err(classify)?;
        if rows.next().await.map_err(classify)?.is_some() {
            return Err(WriteFailure::DuplicateRun);
        }

        let coverage = record.summary.coverage;
        let resources = coverage.resources;
        let statement = "INSERT INTO runs (
                    run_id, application, seed_url, recorded_at_unix_secs, complete, budget_exhausted,
                    robots, discovered_urls, fetched_urls, analysed_urls, failed_urls,
                    skipped_budget_urls, cancelled_urls, robots_blocked_urls, queue_rejections,
                    duplicate_offers, max_pages, max_depth, resources_discovered,
                    resources_fetched, resources_failed, resources_skipped, resources_cancelled,
                    resources_truncated, resources_external_refused, resources_max
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)";
        connection
            .execute(
                statement,
                turso::params![
                    record.run_id,
                    record.application,
                    record.summary.seed.as_str(),
                    epoch(record.recorded_at_unix_secs),
                    flag(coverage.complete),
                    flag(record.summary.budget_exhausted),
                    robots_label(coverage.robots),
                    count(coverage.discovered_urls),
                    count(coverage.fetched_urls),
                    count(coverage.analysed_urls),
                    count(coverage.failed_urls),
                    count(coverage.skipped_budget_urls),
                    count(coverage.cancelled_urls),
                    count(coverage.robots_blocked_urls),
                    count(coverage.queue_rejections),
                    count(coverage.duplicate_offers),
                    count(coverage.max_pages),
                    count(coverage.max_depth),
                    count(resources.discovered_resources),
                    count(resources.fetched_resources),
                    count(resources.failed_resources),
                    count(resources.skipped_resources),
                    count(resources.cancelled_resources),
                    count(resources.truncated_resources),
                    count(resources.external_refused),
                    count(resources.max_resources),
                ],
            )
            .await
            .map_err(classify)?;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn insert_observations(
        &self,
        connection: &turso::Connection,
        record: CrawlRecord<'_>,
    ) -> Result<(), WriteFailure> {
        for page in &record.summary.pages {
            connection
                .execute(
                    "INSERT INTO pages (run_id, url, depth, page_type, status)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(run_id, url) DO NOTHING",
                    (
                        record.run_id,
                        page.url.as_str(),
                        count(page.depth),
                        page_type_label(page.page_type),
                        page_status_label(page.status),
                    ),
                )
                .await
                .map_err(classify)?;
        }

        for resource in &record.summary.resources {
            let signals_json = resource
                .content_signals
                .as_ref()
                .and_then(|s| serde_json::to_string(s).ok());
            let content_hash_hex = resource.content_hash.map(|h| format!("{h:016x}"));
            let image_width = resource.image_dimensions.map(|(w, _)| i64::from(w));
            let image_height = resource.image_dimensions.map(|(_, h)| i64::from(h));
            connection
                .execute(
                    "INSERT INTO resources (run_id, url, kind, status, http_status, content_type,
                        byte_len, truncated, content_encoding, cache_control, etag_present,
                        last_modified_present, error, content_signals_json, content_hash,
                        sniffed_mime, image_width, image_height)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
                     ON CONFLICT(run_id, url) DO NOTHING",
                    turso::params![
                        record.run_id,
                        resource.url.as_str(),
                        resource_kind_label(resource.kind),
                        resource_status_label(resource.status),
                        resource.http_status.map(i64::from),
                        resource.content_type.clone(),
                        resource.byte_len.map(epoch),
                        flag(resource.truncated),
                        resource.content_encoding.clone(),
                        resource.cache_control.clone(),
                        resource.etag_present.map(i64::from),
                        resource.last_modified_present.map(i64::from),
                        resource.error.clone(),
                        signals_json,
                        content_hash_hex,
                        resource.sniffed_mime.clone(),
                        image_width,
                        image_height,
                    ],
                )
                .await
                .map_err(classify)?;
        }

        for issue in &record.summary.systemic_issues {
            connection
                .execute(
                    "INSERT INTO systemic_issues
                        (run_id, issue_id, rule_id, affected_urls, classification, summary)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(run_id, issue_id) DO NOTHING",
                    (
                        record.run_id,
                        issue.id.as_str(),
                        issue.rule_id.to_string(),
                        count(issue.affected_urls.len()),
                        systemic_label(issue.classification),
                        issue.summary.clone(),
                    ),
                )
                .await
                .map_err(classify)?;
        }

        insert_graph_results(connection, record.run_id, &record.summary.graph_results).await?;
        insert_page_validators(
            connection,
            record.application,
            &record.summary.page_validators,
            epoch(record.recorded_at_unix_secs),
        )
        .await?;

        for edge in &record.summary.page_resources {
            connection
                .execute(
                    "INSERT INTO page_resources (run_id, page_url, resource_url, kind)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(run_id, page_url, resource_url) DO NOTHING",
                    (
                        record.run_id,
                        edge.page_url.as_str(),
                        edge.resource_url.as_str(),
                        resource_kind_label(edge.kind),
                    ),
                )
                .await
                .map_err(classify)?;
        }

        self.insert_page_findings(connection, record.run_id, &record.summary.page_diagnostics)
            .await?;
        self.insert_dwarf_totals(connection, record.run_id, &record.summary.analysis_totals)
            .await?;
        Ok(())
    }

    /// Writes per-page findings and the evidence references that raised them.
    ///
    /// Split from [`Self::insert_observations`] purely to keep each write routine
    /// readable; both run inside the caller's transaction.
    async fn insert_page_findings(
        &self,
        connection: &turso::Connection,
        run_id: &str,
        pages: &[crate::discovery::PageDiagnostics],
    ) -> Result<(), WriteFailure> {
        for page in pages {
            for (finding_index, finding) in page.findings.iter().enumerate() {
                connection
                    .execute(
                        "INSERT INTO page_findings (run_id, page_url, finding_index, rule_id,
                            dwarf, severity, confidence, title, summary, remediation)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                         ON CONFLICT(run_id, page_url, finding_index) DO NOTHING",
                        (
                            run_id,
                            page.url.as_str(),
                            count(finding_index),
                            finding.rule_id.to_string(),
                            finding.dwarf_id.config_key(),
                            severity_label(finding.severity),
                            confidence_label(finding.confidence),
                            finding.title.clone(),
                            finding.summary.clone(),
                            finding.remediation.clone(),
                        ),
                    )
                    .await
                    .map_err(classify)?;

                for (evidence_index, reference) in finding.evidence_refs.iter().enumerate() {
                    connection
                        .execute(
                            "INSERT INTO finding_evidence (run_id, page_url, finding_index,
                                evidence_index, source, detail)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                             ON CONFLICT(run_id, page_url, finding_index, evidence_index)
                                 DO NOTHING",
                            (
                                run_id,
                                page.url.as_str(),
                                count(finding_index),
                                count(evidence_index),
                                evidence_source_label(reference.source),
                                reference.detail.clone(),
                            ),
                        )
                        .await
                        .map_err(classify)?;
                }
            }
        }

        Ok(())
    }

    /// Writes the per-specialist verdict counts for one run.
    async fn insert_dwarf_totals(
        &self,
        connection: &turso::Connection,
        run_id: &str,
        totals: &[crate::discovery::DwarfAnalysisTotal],
    ) -> Result<(), WriteFailure> {
        for total in totals {
            connection
                .execute(
                    "INSERT INTO dwarf_totals (run_id, dwarf, checks_evaluated, checks_passed,
                        checks_failed, checks_skipped, checks_unavailable, findings_count)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(run_id, dwarf) DO NOTHING",
                    (
                        run_id,
                        total.dwarf_id.config_key(),
                        count(total.checks_evaluated),
                        count(total.checks_passed),
                        count(total.checks_failed),
                        count(total.checks_skipped),
                        count(total.checks_unavailable),
                        count(total.findings_count),
                    ),
                )
                .await
                .map_err(classify)?;
        }
        Ok(())
    }

    /// Reads the coverage record of one run.
    ///
    /// Returns `None` when the run was never recorded; an absent run is not an
    /// empty one.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn coverage(&self, run_id: &str) -> Result<Option<StoredCoverage>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT robots, discovered_urls, fetched_urls, analysed_urls, failed_urls,
                        skipped_budget_urls, cancelled_urls, robots_blocked_urls, queue_rejections,
                        duplicate_offers, complete, budget_exhausted,
                        resources_discovered, resources_fetched, resources_failed,
                        resources_skipped, resources_cancelled, resources_truncated,
                        resources_external_refused, resources_max
                 FROM runs WHERE run_id = ?1",
                (run_id,),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };

        let robots = robots_from_label(&row.get::<String>(0)?).ok_or_else(|| {
            unknown_value("robots outcome", &row.get::<String>(0).unwrap_or_default())
        })?;

        Ok(Some(StoredCoverage {
            discovered_urls: positive(&row, 1)?,
            fetched_urls: positive(&row, 2)?,
            analysed_urls: positive(&row, 3)?,
            failed_urls: positive(&row, 4)?,
            skipped_budget_urls: positive(&row, 5)?,
            cancelled_urls: positive(&row, 6)?,
            robots_blocked_urls: positive(&row, 7)?,
            queue_rejections: positive(&row, 8)?,
            duplicate_offers: positive(&row, 9)?,
            complete: row.get::<i64>(10)? != 0,
            budget_exhausted: row.get::<i64>(11)? != 0,
            robots,
            resources: StoredResourceCoverage {
                discovered_resources: positive(&row, 12)?,
                fetched_resources: positive(&row, 13)?,
                failed_resources: positive(&row, 14)?,
                skipped_resources: positive(&row, 15)?,
                cancelled_resources: positive(&row, 16)?,
                truncated_resources: positive(&row, 17)?,
                external_refused: positive(&row, 18)?,
                max_resources: positive(&row, 19)?,
            },
        }))
    }

    /// Lists recorded runs, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn runs(&self, limit: usize) -> Result<Vec<StoredRun>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT run_id, application, seed_url, recorded_at_unix_secs, complete,
                        discovered_urls
                 FROM runs ORDER BY recorded_at_unix_secs DESC, rowid DESC LIMIT ?1",
                (bounded_limit(limit),),
            )
            .await?;

        let mut runs = Vec::new();
        while let Some(row) = rows.next().await? {
            runs.push(StoredRun {
                run_id: row.get::<String>(0)?,
                application: row.get::<String>(1)?,
                seed_url: row.get::<String>(2)?,
                recorded_at_unix_secs: non_negative(&row, 3)?,
                complete: row.get::<i64>(4)? != 0,
                discovered_urls: positive(&row, 5)?,
            });
        }
        Ok(runs)
    }

    /// Lists pages of one run, optionally restricted to one crawl status.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn pages(
        &self,
        run_id: &str,
        status: Option<PageCrawlStatus>,
        limit: usize,
    ) -> Result<Vec<StoredPage>, StoreError> {
        let connection = self.database.connect()?;
        let limit = bounded_limit(limit);
        let mut rows = match status {
            Some(status) => {
                connection
                    .query(
                        "SELECT url, depth, page_type, status FROM pages
                         WHERE run_id = ?1 AND status = ?2 ORDER BY url ASC LIMIT ?3",
                        (run_id, page_status_label(status), limit),
                    )
                    .await?
            }
            None => {
                connection
                    .query(
                        "SELECT url, depth, page_type, status FROM pages
                         WHERE run_id = ?1 ORDER BY url ASC LIMIT ?2",
                        (run_id, limit),
                    )
                    .await?
            }
        };

        let mut pages = Vec::new();
        while let Some(row) = rows.next().await? {
            let page_type = row.get::<String>(2)?;
            let status = row.get::<String>(3)?;
            pages.push(StoredPage {
                url: row.get::<String>(0)?,
                depth: positive(&row, 1)?,
                page_type: page_type_from_label(&page_type)
                    .ok_or_else(|| unknown_value("page type", &page_type))?,
                status: page_status_from_label(&status)
                    .ok_or_else(|| unknown_value("page status", &status))?,
            });
        }
        Ok(pages)
    }

    /// Lists subresources of one run, optionally restricted to one kind.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn resources(
        &self,
        run_id: &str,
        kind: Option<ResourceKind>,
        limit: usize,
    ) -> Result<Vec<ResourceObservation>, StoreError> {
        let connection = self.database.connect()?;
        let limit = bounded_limit(limit);
        let mut rows =
            match kind {
                Some(kind) => connection
                    .query(
                        "SELECT url, kind, status, http_status, content_type, byte_len, truncated,
                                content_encoding, cache_control, etag_present, last_modified_present,
                                error, content_signals_json, content_hash, sniffed_mime,
                                image_width, image_height
                         FROM resources WHERE run_id = ?1 AND kind = ?2 ORDER BY url ASC LIMIT ?3",
                        (run_id, resource_kind_label(kind), limit),
                    )
                    .await?,
                None => connection
                    .query(
                        "SELECT url, kind, status, http_status, content_type, byte_len, truncated,
                                content_encoding, cache_control, etag_present, last_modified_present,
                                error, content_signals_json, content_hash, sniffed_mime,
                                image_width, image_height
                         FROM resources WHERE run_id = ?1 ORDER BY url ASC LIMIT ?2",
                        (run_id, limit),
                    )
                    .await?,
            };

        let mut resources = Vec::new();
        while let Some(row) = rows.next().await? {
            let kind_label = row.get::<String>(1)?;
            let status_label = row.get::<String>(2)?;
            let kind = resource_kind_from_label(&kind_label)
                .ok_or_else(|| unknown_value("resource kind", &kind_label))?;
            let status = resource_status_from_label(&status_label)
                .ok_or_else(|| unknown_value("resource status", &status_label))?;
            let content_signals = row
                .get::<String>(12)
                .ok()
                .and_then(|json| serde_json::from_str(&json).ok());
            let content_hash = row
                .get::<String>(13)
                .ok()
                .and_then(|hex| u64::from_str_radix(&hex, 16).ok());
            let sniffed_mime = row.get::<String>(14).ok();
            let image_dimensions = match (row.get::<i64>(15).ok(), row.get::<i64>(16).ok()) {
                (Some(w), Some(h)) if w > 0 && h > 0 => {
                    u32::try_from(w).ok().zip(u32::try_from(h).ok())
                }
                _ => None,
            };
            resources.push(ResourceObservation {
                url: row.get::<String>(0)?,
                kind,
                status,
                http_status: optional_u16(&row, 3)?,
                content_type: row.get::<String>(4).ok(),
                byte_len: optional_u64(&row, 5)?,
                content_encoding: row.get::<String>(7).ok(),
                cache_control: row.get::<String>(8).ok(),
                etag_present: optional_flag(&row, 9),
                last_modified_present: optional_flag(&row, 10),
                truncated: row.get::<i64>(6)? != 0,
                error: row.get::<String>(11).ok(),
                content_signals,
                content_hash,
                sniffed_mime,
                image_dimensions,
            });
        }
        Ok(resources)
    }

    /// Lists the pages that reference one subresource, sorted by page URL.
    ///
    /// This is the leverage query: a defect in a stylesheet referenced by three hundred pages is
    /// one remediation, not three hundred findings. The result is bounded like every other read.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn resource_dependents(
        &self,
        run_id: &str,
        resource_url: &str,
        limit: usize,
    ) -> Result<Vec<StoredDependent>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT page_url, kind FROM page_resources
                 WHERE run_id = ?1 AND resource_url = ?2
                 ORDER BY page_url ASC LIMIT ?3",
                (run_id, resource_url, bounded_limit(limit)),
            )
            .await?;

        let mut dependents = Vec::new();
        while let Some(row) = rows.next().await? {
            let kind_label = row.get::<String>(1)?;
            let kind = resource_kind_from_label(&kind_label)
                .ok_or_else(|| unknown_value("resource kind", &kind_label))?;
            dependents.push(StoredDependent {
                page_url: row.get::<String>(0)?,
                kind,
            });
        }
        Ok(dependents)
    }

    /// Lists retained findings of one run, optionally narrowed to a page and a severity.
    ///
    /// Both filters are optional; `None` means "no restriction", not "unavailable". The limit is
    /// never widened, and evidence references are read for each returned finding.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a query fails or a stored label is not recognised.
    pub async fn findings(
        &self,
        run_id: &str,
        page_url: Option<&str>,
        severity: Option<Severity>,
        limit: usize,
    ) -> Result<Vec<StoredFinding>, StoreError> {
        let connection = self.database.connect()?;
        let severity_label_value = severity.map(severity_label);
        let mut rows = connection
            .query(
                "SELECT page_url, finding_index, rule_id, dwarf, severity, confidence, title,
                        summary, remediation
                 FROM page_findings
                 WHERE run_id = ?1
                   AND (?2 IS NULL OR page_url = ?2)
                   AND (?3 IS NULL OR severity = ?3)
                 ORDER BY page_url ASC, finding_index ASC
                 LIMIT ?4",
                (run_id, page_url, severity_label_value, bounded_limit(limit)),
            )
            .await?;

        let mut findings = Vec::new();
        while let Some(row) = rows.next().await? {
            let dwarf_label = row.get::<String>(3)?;
            let dwarf_id = DwarfId::from_config_key(&dwarf_label)
                .ok_or_else(|| unknown_value("dwarf", &dwarf_label))?;
            let severity_value = row.get::<String>(4)?;
            let severity = severity_from_label(&severity_value)
                .ok_or_else(|| unknown_value("severity", &severity_value))?;
            let confidence_value = row.get::<String>(5)?;
            let confidence = confidence_from_label(&confidence_value)
                .ok_or_else(|| unknown_value("confidence", &confidence_value))?;
            let page = row.get::<String>(0)?;
            let index = positive(&row, 1)?;

            findings.push(StoredFinding {
                page_url: page.clone(),
                finding_index: index,
                rule_id: row.get::<String>(2)?,
                dwarf_id,
                severity,
                confidence,
                title: row.get::<String>(6)?,
                summary: row.get::<String>(7)?,
                remediation: row.get::<String>(8).ok(),
                evidence_refs: self
                    .finding_evidence(&connection, run_id, &page, index)
                    .await?,
            });
        }
        Ok(findings)
    }

    async fn finding_evidence(
        &self,
        connection: &turso::Connection,
        run_id: &str,
        page_url: &str,
        finding_index: usize,
    ) -> Result<Vec<EvidenceRef>, StoreError> {
        let mut rows = connection
            .query(
                "SELECT source, detail FROM finding_evidence
                 WHERE run_id = ?1 AND page_url = ?2 AND finding_index = ?3
                 ORDER BY evidence_index ASC",
                (run_id, page_url, count(finding_index)),
            )
            .await?;
        let mut refs = Vec::new();
        while let Some(row) = rows.next().await? {
            let label = row.get::<String>(0)?;
            // A label this build cannot interpret is skipped rather than mapped onto a
            // plausible source, which would attach the evidence to the wrong observation.
            if let Some(source) = evidence_source_from_label(&label) {
                refs.push(EvidenceRef::new(source, row.get::<String>(1)?));
            }
        }
        Ok(refs)
    }

    /// Lists each specialist's verdict totals for one run.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails or a stored dwarf key is not recognised.
    pub async fn dwarf_totals(&self, run_id: &str) -> Result<Vec<StoredDwarfTotal>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT dwarf, checks_evaluated, checks_passed, checks_failed, checks_skipped,
                        checks_unavailable, findings_count
                 FROM dwarf_totals WHERE run_id = ?1 ORDER BY dwarf ASC",
                (run_id,),
            )
            .await?;

        let mut totals = Vec::new();
        while let Some(row) = rows.next().await? {
            let label = row.get::<String>(0)?;
            let dwarf_id =
                DwarfId::from_config_key(&label).ok_or_else(|| unknown_value("dwarf", &label))?;
            totals.push(StoredDwarfTotal {
                dwarf_id,
                checks_evaluated: positive(&row, 1)?,
                checks_passed: positive(&row, 2)?,
                checks_failed: positive(&row, 3)?,
                checks_skipped: positive(&row, 4)?,
                checks_unavailable: positive(&row, 5)?,
                findings_count: positive(&row, 6)?,
            });
        }
        Ok(totals)
    }

    /// Lists systemic clusters of one run, ordered by affected breadth.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query fails.
    pub async fn systemic_issues(
        &self,
        run_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredSystemicIssue>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT issue_id, rule_id, affected_urls, classification, summary
                 FROM systemic_issues WHERE run_id = ?1
                 ORDER BY affected_urls DESC, issue_id ASC LIMIT ?2",
                (run_id, bounded_limit(limit)),
            )
            .await?;

        let mut issues = Vec::new();
        while let Some(row) = rows.next().await? {
            issues.push(StoredSystemicIssue {
                issue_id: row.get::<String>(0)?,
                rule_id: row.get::<String>(1)?,
                affected_urls: positive(&row, 2)?,
                classification: row.get::<String>(3)?,
                summary: row.get::<String>(4)?,
            });
        }
        Ok(issues)
    }

    /// Returns persisted site-wide `graph.*` [`crate::domain::AnalyserResult`] entries for `run_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the query or JSON deserialisation fails.
    pub async fn graph_results(
        &self,
        run_id: &str,
    ) -> Result<Vec<crate::domain::AnalyserResult>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT payload_json FROM graph_results WHERE run_id = ?1 ORDER BY dwarf_id ASC",
                [run_id],
            )
            .await?;

        let mut results = Vec::new();
        while let Some(row) = rows.next().await? {
            let raw = row.get::<String>(0)?;
            let parsed: crate::domain::AnalyserResult =
                serde_json::from_str(&raw).map_err(|err| {
                    StoreError::Database(format!("invalid persisted graph_results JSON: {err}"))
                })?;
            results.push(parsed);
        }
        Ok(results)
    }

    /// Persists an incremental crawl checkpoint for `checkpoint.application`, enabling resume.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if serialisation or the `SQLite` upsert fails.
    pub async fn save_checkpoint(&self, checkpoint: &CrawlCheckpoint) -> Result<(), StoreError> {
        let entries = if checkpoint.frontier_entries.is_empty() {
            checkpoint
                .frontier_urls
                .iter()
                .map(|url| CrawlCheckpointEntry {
                    url: url.clone(),
                    depth: 1,
                    source: crate::discovery::DiscoverySource::PreviousRun,
                })
                .collect::<Vec<_>>()
        } else {
            checkpoint.frontier_entries.clone()
        };
        let payload = CrawlCheckpointPayload {
            frontier_entries: entries,
            in_flight_entries: checkpoint.in_flight_entries.clone(),
        };
        let frontier_json = serde_json::to_string(&payload)
            .map_err(|e| StoreError::Database(format!("failed to serialise frontier: {e}")))?;
        let visited_json = serde_json::to_string(&checkpoint.visited_urls)
            .map_err(|e| StoreError::Database(format!("failed to serialise visited: {e}")))?;
        let connection = self.database.connect()?;
        connection
            .execute(
                "CREATE TABLE IF NOT EXISTS crawl_checkpoints (
                    application TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    frontier_json TEXT NOT NULL,
                    visited_urls_json TEXT NOT NULL,
                    updated_at_unix_secs INTEGER NOT NULL
                )",
                (),
            )
            .await?;
        connection
            .execute(
                "INSERT INTO crawl_checkpoints
                 (application, run_id, frontier_json, visited_urls_json, updated_at_unix_secs)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(application) DO UPDATE SET
                    run_id = excluded.run_id,
                    frontier_json = excluded.frontier_json,
                    visited_urls_json = excluded.visited_urls_json,
                    updated_at_unix_secs = excluded.updated_at_unix_secs",
                (
                    checkpoint.application.as_str(),
                    checkpoint.run_id.as_str(),
                    frontier_json,
                    visited_json,
                    checkpoint.updated_at_unix_secs,
                ),
            )
            .await?;
        Ok(())
    }

    /// Loads the latest crawl checkpoint for `application`, if one exists.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query or JSON deserialisation fails.
    pub async fn load_checkpoint(
        &self,
        application: &str,
    ) -> Result<Option<CrawlCheckpoint>, StoreError> {
        let connection = self.database.connect()?;
        connection
            .execute(
                "CREATE TABLE IF NOT EXISTS crawl_checkpoints (
                    application TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    frontier_json TEXT NOT NULL,
                    visited_urls_json TEXT NOT NULL,
                    updated_at_unix_secs INTEGER NOT NULL
                )",
                (),
            )
            .await?;
        let mut rows = connection
            .query(
                "SELECT run_id, frontier_json, visited_urls_json, updated_at_unix_secs
                 FROM crawl_checkpoints WHERE application = ?1",
                [application],
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };
        let run_id = row.get::<String>(0)?;
        let frontier_raw = row.get::<String>(1)?;
        let visited_raw = row.get::<String>(2)?;
        let updated_at_unix_secs = row.get::<i64>(3)?;
        let (frontier_entries, in_flight_entries) =
            if let Ok(payload) = serde_json::from_str::<CrawlCheckpointPayload>(&frontier_raw) {
                (payload.frontier_entries, payload.in_flight_entries)
            } else if let Ok(frontier_urls) = serde_json::from_str::<Vec<String>>(&frontier_raw) {
                (
                    frontier_urls
                        .iter()
                        .map(|url| CrawlCheckpointEntry {
                            url: url.clone(),
                            depth: 1,
                            source: crate::discovery::DiscoverySource::PreviousRun,
                        })
                        .collect(),
                    Vec::new(),
                )
            } else {
                return Err(StoreError::Database(
                    "invalid checkpoint frontier JSON".to_owned(),
                ));
            };
        let frontier_urls = frontier_entries
            .iter()
            .map(|entry| entry.url.clone())
            .collect();
        let visited_urls = serde_json::from_str(&visited_raw)
            .map_err(|e| StoreError::Database(format!("invalid checkpoint visited JSON: {e}")))?;
        Ok(Some(CrawlCheckpoint {
            application: application.to_owned(),
            run_id,
            frontier_urls,
            frontier_entries,
            in_flight_entries,
            visited_urls,
            updated_at_unix_secs,
        }))
    }

    /// Deletes any saved crawl checkpoint for `application`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the `SQLite` delete fails.
    pub async fn clear_checkpoint(&self, application: &str) -> Result<(), StoreError> {
        let connection = self.database.connect()?;
        connection
            .execute(
                "CREATE TABLE IF NOT EXISTS crawl_checkpoints (
                    application TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    frontier_json TEXT NOT NULL,
                    visited_urls_json TEXT NOT NULL,
                    updated_at_unix_secs INTEGER NOT NULL
                )",
                (),
            )
            .await?;
        connection
            .execute(
                "DELETE FROM crawl_checkpoints WHERE application = ?1",
                [application],
            )
            .await?;
        Ok(())
    }

    /// Returns stored pages from the most recent fresh run for `application` within `max_age_secs`
    /// for incremental scan reuse, or an empty vector when no fresh run exists.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying the store fails.
    pub async fn latest_known_pages(
        &self,
        application: &str,
        max_age_secs: i64,
        now_unix_secs: i64,
    ) -> Result<Vec<StoredPage>, StoreError> {
        let connection = self.database.connect()?;
        let min_ts = now_unix_secs.saturating_sub(max_age_secs);
        let mut rows = connection
            .query(
                "SELECT run_id FROM runs
                 WHERE application = ?1 AND recorded_at_unix_secs >= ?2
                 ORDER BY recorded_at_unix_secs DESC, rowid DESC LIMIT 1",
                (application, min_ts),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(Vec::new());
        };
        let run_id = row.get::<String>(0)?;
        self.pages(&run_id, None, MAX_READ_ROWS).await
    }

    /// Loads fresh (`<= max_age_secs`) `ETag` / `Last-Modified` validators for `application`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying the store fails.
    pub async fn page_validators(
        &self,
        application: &str,
        max_age_secs: i64,
        now_unix_secs: i64,
    ) -> Result<std::collections::BTreeMap<String, crate::discovery::HttpValidators>, StoreError>
    {
        let connection = self.database.connect()?;
        let min_ts = now_unix_secs.saturating_sub(max_age_secs);
        let mut rows = connection
            .query(
                "SELECT url, etag, last_modified FROM page_validators
                 WHERE application = ?1 AND recorded_at_unix_secs >= ?2
                 LIMIT ?3",
                (application, min_ts, bounded_limit(MAX_READ_ROWS)),
            )
            .await?;
        let mut out = std::collections::BTreeMap::new();
        while let Some(row) = rows.next().await? {
            let url = row.get::<String>(0)?;
            let etag = row.get::<Option<String>>(1)?;
            let last_modified = row.get::<Option<String>>(2)?;
            out.insert(
                url,
                crate::discovery::HttpValidators {
                    etag,
                    last_modified,
                },
            );
        }
        Ok(out)
    }

    /// Loads persisted HTTP cache validators (`ETag` / `Last-Modified`) together with
    /// cached per-page evidence for `304 Not Modified` rehydration.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying the store fails.
    pub async fn page_validators_with_cache(
        &self,
        application: &str,
        max_age_secs: i64,
        now_unix_secs: i64,
    ) -> Result<
        (
            std::collections::BTreeMap<String, crate::discovery::HttpValidators>,
            std::collections::BTreeMap<String, crate::discovery::CachedPageEvidence>,
        ),
        StoreError,
    > {
        let connection = self.database.connect()?;
        let min_ts = now_unix_secs.saturating_sub(max_age_secs);
        let mut rows = connection
            .query(
                "SELECT url, etag, last_modified, cached_page_json FROM page_validators
                 WHERE application = ?1 AND recorded_at_unix_secs >= ?2
                 LIMIT ?3",
                (application, min_ts, bounded_limit(MAX_READ_ROWS)),
            )
            .await?;
        let mut validators = std::collections::BTreeMap::new();
        let mut cached = std::collections::BTreeMap::new();
        while let Some(row) = rows.next().await? {
            let url = row.get::<String>(0)?;
            let etag = row.get::<Option<String>>(1)?;
            let last_modified = row.get::<Option<String>>(2)?;
            let cached_json = row.get::<Option<String>>(3)?;
            if let Some(json) = cached_json
                && let Ok(page) =
                    serde_json::from_str::<crate::discovery::CachedPageEvidence>(&json)
                && page.rules_version == crate::discovery::CACHE_RULES_VERSION
            {
                cached.insert(url.clone(), page);
            }
            validators.insert(
                url,
                crate::discovery::HttpValidators {
                    etag,
                    last_modified,
                },
            );
        }
        Ok((validators, cached))
    }
}

/// Resumable crawl frontier/visited checkpoint persisted in [`EvidenceStore`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CrawlCheckpoint {
    /// Application seed URL/key.
    pub application: String,
    /// Active run identifier.
    pub run_id: String,
    /// Remaining unvisited frontier URLs.
    pub frontier_urls: Vec<String>,
    /// Frontier entries with depth and discovery provenance.
    #[serde(default)]
    pub frontier_entries: Vec<CrawlCheckpointEntry>,
    /// Work dequeued but not yet durably completed when the checkpoint was captured.
    #[serde(default)]
    pub in_flight_entries: Vec<CrawlCheckpointEntry>,
    /// URLs already visited in this run.
    pub visited_urls: Vec<String>,
    /// Checkpoint timestamp in Unix seconds.
    pub updated_at_unix_secs: i64,
}

/// One recoverable crawl frontier or in-flight entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CrawlCheckpointEntry {
    /// Normalised URL.
    pub url: String,
    /// Link-following depth from the seed.
    pub depth: usize,
    /// Stable discovery source.
    pub source: crate::discovery::DiscoverySource,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct CrawlCheckpointPayload {
    #[serde(default)]
    frontier_entries: Vec<CrawlCheckpointEntry>,
    #[serde(default)]
    in_flight_entries: Vec<CrawlCheckpointEntry>,
}

async fn insert_page_validators(
    connection: &turso::Connection,
    application: &str,
    validators: &[crate::discovery::PageValidator],
    recorded_at_unix_secs: i64,
) -> Result<(), WriteFailure> {
    for v in validators {
        let cached_json = v
            .cached_page
            .as_ref()
            .and_then(|page| serde_json::to_string(page).ok());
        connection
            .execute(
                "INSERT INTO page_validators (application, url, etag, last_modified, cached_page_json, recorded_at_unix_secs)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(application, url) DO UPDATE SET
                   etag = excluded.etag,
                   last_modified = excluded.last_modified,
                   cached_page_json = excluded.cached_page_json,
                   recorded_at_unix_secs = excluded.recorded_at_unix_secs",
                (
                    application,
                    v.url.as_str(),
                    v.etag.as_deref(),
                    v.last_modified.as_deref(),
                    cached_json.as_deref(),
                    recorded_at_unix_secs,
                ),
            )
            .await
            .map_err(classify)?;
    }
    Ok(())
}

async fn insert_graph_results(
    connection: &turso::Connection,
    run_id: &str,
    graph_results: &[crate::domain::AnalyserResult],
) -> Result<(), WriteFailure> {
    for analyser in graph_results {
        let payload_json = serde_json::to_string(analyser).map_err(|err| {
            WriteFailure::Permanent(StoreError::Database(format!(
                "failed to serialise graph_results: {err}"
            )))
        })?;
        connection
            .execute(
                "INSERT INTO graph_results (run_id, dwarf_id, payload_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(run_id, dwarf_id) DO UPDATE SET payload_json = excluded.payload_json",
                (run_id, analyser.dwarf_id.display_name(), payload_json),
            )
            .await
            .map_err(classify)?;
    }
    Ok(())
}

/// Internal classification of a failed write attempt.
enum WriteFailure {
    /// The run identifier already exists; retrying cannot help.
    DuplicateRun,
    /// A concurrent transaction won; the batch may be retried.
    Retryable,
    /// Anything else, reported as produced.
    Permanent(StoreError),
}

fn classify(error: turso::Error) -> WriteFailure {
    if is_retryable(&error) {
        return WriteFailure::Retryable;
    }
    WriteFailure::Permanent(StoreError::from(error))
}

fn is_retryable(error: &turso::Error) -> bool {
    match error {
        turso::Error::Busy(_) | turso::Error::BusySnapshot(_) => true,
        turso::Error::Error(message) => {
            let lowered = message.to_ascii_lowercase();
            lowered.contains("conflict") || lowered.contains("busy")
        }
        _ => false,
    }
}

async fn rollback(connection: &turso::Connection) {
    // A failed rollback leaves the connection in the same state as a dropped
    // transaction: the engine discards it. Reporting it here would mask the
    // original failure, which is the one the caller can act on.
    let _ = connection.execute("ROLLBACK", ()).await;
}

async fn initialise(database: &Database) -> Result<(), StoreError> {
    let connection = database.connect()?;
    let found = read_user_version(&connection).await?;
    if found > SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    if found == SCHEMA_VERSION {
        return Ok(());
    }

    let mut mode = connection
        .query("PRAGMA journal_mode = 'mvcc'", ())
        .await
        .map_err(StoreError::from)?;
    while mode.next().await.map_err(StoreError::from)?.is_some() {}
    connection
        .execute("PRAGMA foreign_keys = ON", ())
        .await
        .map_err(StoreError::from)?;
    let mut version = found;
    if version < 1 {
        connection
            .execute_batch(SCHEMA_V1)
            .await
            .map_err(StoreError::from)?;
        version = 1;
    }
    if version < 2 {
        connection
            .execute_batch(MIGRATION_V2)
            .await
            .map_err(StoreError::from)?;
        version = 2;
    }
    if version < 3 {
        connection
            .execute_batch(MIGRATION_V3)
            .await
            .map_err(StoreError::from)?;
        version = 3;
    }
    if version < 4 {
        connection
            .execute_batch(MIGRATION_V4)
            .await
            .map_err(StoreError::from)?;
        version = 4;
    }
    if version < 5 {
        connection
            .execute_batch(MIGRATION_V5)
            .await
            .map_err(StoreError::from)?;
        version = 5;
    }
    if version < 6 {
        connection
            .execute_batch(MIGRATION_V6)
            .await
            .map_err(StoreError::from)?;
        version = 6;
    }
    if version < 7 {
        connection
            .execute_batch(MIGRATION_V7)
            .await
            .map_err(StoreError::from)?;
        version = 7;
    }
    if version < 8 {
        connection
            .execute_batch(MIGRATION_V8)
            .await
            .map_err(StoreError::from)?;
        version = 8;
    }
    connection
        .execute(format!("PRAGMA user_version = {version}"), ())
        .await
        .map_err(StoreError::from)?;
    Ok(())
}

async fn read_user_version(connection: &turso::Connection) -> Result<i64, StoreError> {
    let mut rows = connection.query("PRAGMA user_version", ()).await?;
    let version = match rows.next().await? {
        Some(row) => row.get::<i64>(0)?,
        None => 0,
    };
    Ok(version)
}

const SCHEMA_V1: &str = "
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    application TEXT NOT NULL,
    seed_url TEXT NOT NULL,
    recorded_at_unix_secs INTEGER NOT NULL,
    complete INTEGER NOT NULL,
    budget_exhausted INTEGER NOT NULL,
    robots TEXT NOT NULL,
    discovered_urls INTEGER NOT NULL,
    fetched_urls INTEGER NOT NULL,
    analysed_urls INTEGER NOT NULL,
    failed_urls INTEGER NOT NULL,
    skipped_budget_urls INTEGER NOT NULL,
    cancelled_urls INTEGER NOT NULL,
    robots_blocked_urls INTEGER NOT NULL,
    queue_rejections INTEGER NOT NULL,
    duplicate_offers INTEGER NOT NULL,
    max_pages INTEGER NOT NULL,
    max_depth INTEGER NOT NULL,
    resources_discovered INTEGER NOT NULL,
    resources_fetched INTEGER NOT NULL,
    resources_failed INTEGER NOT NULL,
    resources_skipped INTEGER NOT NULL,
    resources_cancelled INTEGER NOT NULL,
    resources_truncated INTEGER NOT NULL,
    resources_external_refused INTEGER NOT NULL,
    resources_max INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pages (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    depth INTEGER NOT NULL,
    page_type TEXT NOT NULL,
    status TEXT NOT NULL,
    PRIMARY KEY (run_id, url)
);
CREATE INDEX IF NOT EXISTS pages_by_status ON pages(run_id, status);

CREATE TABLE IF NOT EXISTS resources (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    content_type TEXT,
    byte_len INTEGER,
    truncated INTEGER NOT NULL,
    PRIMARY KEY (run_id, url)
);
CREATE INDEX IF NOT EXISTS resources_by_kind ON resources(run_id, kind);

CREATE TABLE IF NOT EXISTS systemic_issues (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    issue_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    affected_urls INTEGER NOT NULL,
    classification TEXT NOT NULL,
    summary TEXT NOT NULL,
    PRIMARY KEY (run_id, issue_id)
);
CREATE INDEX IF NOT EXISTS systemic_by_rule ON systemic_issues(run_id, rule_id);
CREATE TABLE IF NOT EXISTS graph_results (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    dwarf_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (run_id, dwarf_id)
);
";

/// Schema v2 adds the resource detail that v1 recorded in memory and then dropped.
///
/// The flags are nullable on purpose: a row written by v1 has no stored header observation, and
/// backfilling `0` would assert an absence nobody verified.
const MIGRATION_V2: &str = "
ALTER TABLE resources ADD COLUMN content_encoding TEXT;
ALTER TABLE resources ADD COLUMN cache_control TEXT;
ALTER TABLE resources ADD COLUMN etag_present INTEGER;
ALTER TABLE resources ADD COLUMN last_modified_present INTEGER;
ALTER TABLE resources ADD COLUMN error TEXT;
";

/// Schema v3 records which pages reference which subresources.
///
/// Without the edge, a shared-resource finding could be counted but never attributed to the
/// pages that would have to change. The edge is independent of acquisition success.
const MIGRATION_V3: &str = "
CREATE TABLE IF NOT EXISTS page_resources (
    run_id TEXT NOT NULL,
    page_url TEXT NOT NULL,
    resource_url TEXT NOT NULL,
    kind TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE,
    PRIMARY KEY (run_id, page_url, resource_url)
);
CREATE INDEX IF NOT EXISTS page_resources_by_resource
    ON page_resources(run_id, resource_url);
";

/// Schema v4 retains what a crawl concluded about each page.
///
/// A run that stored which pages exist but not what was wrong with them forced the next
/// inspection to repeat the acquisition. Findings, the evidence references they were raised
/// from, and each specialist's verdict counts are recorded in the same transaction as the run,
/// so a finding can never reference evidence that was not committed.
const MIGRATION_V4: &str = "
CREATE TABLE IF NOT EXISTS page_findings (
    run_id TEXT NOT NULL,
    page_url TEXT NOT NULL,
    finding_index INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    dwarf TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    remediation TEXT,
    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE,
    PRIMARY KEY (run_id, page_url, finding_index)
);
CREATE INDEX IF NOT EXISTS page_findings_by_rule
    ON page_findings(run_id, rule_id);
CREATE INDEX IF NOT EXISTS page_findings_by_dwarf
    ON page_findings(run_id, dwarf);

CREATE TABLE IF NOT EXISTS finding_evidence (
    run_id TEXT NOT NULL,
    page_url TEXT NOT NULL,
    finding_index INTEGER NOT NULL,
    evidence_index INTEGER NOT NULL,
    source TEXT NOT NULL,
    detail TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE,
    PRIMARY KEY (run_id, page_url, finding_index, evidence_index)
);

CREATE TABLE IF NOT EXISTS dwarf_totals (
    run_id TEXT NOT NULL,
    dwarf TEXT NOT NULL,
    checks_evaluated INTEGER NOT NULL,
    checks_passed INTEGER NOT NULL,
    checks_failed INTEGER NOT NULL,
    checks_skipped INTEGER NOT NULL,
    checks_unavailable INTEGER NOT NULL,
    findings_count INTEGER NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE,
    PRIMARY KEY (run_id, dwarf)
);
";

/// Schema v5 ensures `graph_results` exists on stores created before graph persistence landed.
const MIGRATION_V5: &str = "
CREATE TABLE IF NOT EXISTS graph_results (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    dwarf_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (run_id, dwarf_id)
);
";

/// Schema v6 adds `page_validators` for conditional HTTP re-crawl caching.
const MIGRATION_V6: &str = "
CREATE TABLE IF NOT EXISTS page_validators (
    application TEXT NOT NULL,
    url TEXT NOT NULL,
    etag TEXT,
    last_modified TEXT,
    recorded_at_unix_secs INTEGER NOT NULL,
    PRIMARY KEY (application, url)
);
";

/// Schema v7 adds `cached_page_json` to `page_validators` for `304` evidence rehydration.
const MIGRATION_V7: &str = "
ALTER TABLE page_validators ADD COLUMN cached_page_json TEXT;
";

/// Schema v8 persists `content_signals`, `content_hash`, `sniffed_mime`, and `image_dimensions` on `resources`.
const MIGRATION_V8: &str = "
ALTER TABLE resources ADD COLUMN content_signals_json TEXT;
ALTER TABLE resources ADD COLUMN content_hash TEXT;
ALTER TABLE resources ADD COLUMN sniffed_mime TEXT;
ALTER TABLE resources ADD COLUMN image_width INTEGER;
ALTER TABLE resources ADD COLUMN image_height INTEGER;
";

fn count(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn epoch(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn flag(value: bool) -> i64 {
    i64::from(u8::from(value))
}

/// Clamps a caller's limit without ever widening it.
///
/// A limit of zero returns no rows. Raising it to one would answer a question the caller did not
/// ask, and returning everything would contradict the bound.
fn bounded_limit(limit: usize) -> i64 {
    count(limit.min(MAX_READ_ROWS))
}

fn positive(row: &turso::Row, index: usize) -> Result<usize, StoreError> {
    let value = row.get::<i64>(index)?;
    usize::try_from(value).map_err(|_| unknown_value("non-negative count", &value.to_string()))
}

fn non_negative(row: &turso::Row, index: usize) -> Result<u64, StoreError> {
    let value = row.get::<i64>(index)?;
    u64::try_from(value).map_err(|_| unknown_value("non-negative integer", &value.to_string()))
}

fn optional_flag(row: &turso::Row, index: usize) -> Option<bool> {
    // A NULL column means the observation was never stored, which is not the same as a header
    // verified absent. Returning `None` keeps that distinction visible to callers.
    row.get::<i64>(index).ok().map(|value| value != 0)
}

fn optional_u64(row: &turso::Row, index: usize) -> Result<Option<u64>, StoreError> {
    match row.get::<i64>(index) {
        Ok(value) => u64::try_from(value)
            .map(Some)
            .map_err(|_| unknown_value("non-negative integer", &value.to_string())),
        Err(_) => Ok(None),
    }
}

fn optional_u16(row: &turso::Row, index: usize) -> Result<Option<u16>, StoreError> {
    match row.get::<i64>(index) {
        Ok(value) => u16::try_from(value)
            .map(Some)
            .map_err(|_| unknown_value("HTTP status", &value.to_string())),
        Err(_) => Ok(None),
    }
}

fn unknown_value(kind: &str, value: &str) -> StoreError {
    StoreError::Database(format!(
        "unrecognised {kind} `{value}` in the evidence store"
    ))
}

const fn robots_label(outcome: RobotsOutcome) -> &'static str {
    match outcome {
        RobotsOutcome::Observed => "observed",
        RobotsOutcome::Absent => "absent",
        RobotsOutcome::Unavailable => "unavailable",
    }
}

fn robots_from_label(label: &str) -> Option<RobotsOutcome> {
    match label {
        "observed" => Some(RobotsOutcome::Observed),
        "absent" => Some(RobotsOutcome::Absent),
        "unavailable" => Some(RobotsOutcome::Unavailable),
        _ => None,
    }
}

const fn systemic_label(classification: SystemicClassification) -> &'static str {
    match classification {
        SystemicClassification::RepeatedRuleOccurrence => "repeated_rule_occurrence",
        SystemicClassification::SuspectedSharedTemplate => "suspected_shared_template",
        SystemicClassification::SuspectedCommonConfiguration => "suspected_common_configuration",
        SystemicClassification::VerifiedCommonCause => "verified_common_cause",
    }
}

const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn severity_from_label(label: &str) -> Option<Severity> {
    match label {
        "info" => Some(Severity::Info),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

const fn confidence_label(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Low => "low",
        Confidence::Medium => "medium",
        Confidence::High => "high",
    }
}

fn confidence_from_label(label: &str) -> Option<Confidence> {
    match label {
        "low" => Some(Confidence::Low),
        "medium" => Some(Confidence::Medium),
        "high" => Some(Confidence::High),
        _ => None,
    }
}

/// Records the collector that produced a finding's evidence.
///
/// The labels are the `serde` names of [`EvidenceSource`], so a stored reference and a reference
/// produced in memory agree on their spelling rather than on a second private vocabulary.
const fn evidence_source_label(source: EvidenceSource) -> &'static str {
    match source {
        EvidenceSource::HttpStatus => "http_status",
        EvidenceSource::HttpFinalUrl => "http_final_url",
        EvidenceSource::HttpRedirectChain => "http_redirect_chain",
        EvidenceSource::HttpHeaders => "http_headers",
        EvidenceSource::HttpTiming => "http_timing",
        EvidenceSource::HttpBody => "http_body",
        EvidenceSource::TlsCertificate => "tls_certificate",
        EvidenceSource::BrowserRuntime => "browser_runtime",
        EvidenceSource::LighthouseReport => "lighthouse_report",
        EvidenceSource::AxeReport => "axe_report",
        EvidenceSource::VisualLayout => "visual_layout",
    }
}

fn evidence_source_from_label(label: &str) -> Option<EvidenceSource> {
    match label {
        "http_status" => Some(EvidenceSource::HttpStatus),
        "http_final_url" => Some(EvidenceSource::HttpFinalUrl),
        "http_redirect_chain" => Some(EvidenceSource::HttpRedirectChain),
        "http_headers" => Some(EvidenceSource::HttpHeaders),
        "http_timing" => Some(EvidenceSource::HttpTiming),
        "http_body" => Some(EvidenceSource::HttpBody),
        "tls_certificate" => Some(EvidenceSource::TlsCertificate),
        "browser_runtime" => Some(EvidenceSource::BrowserRuntime),
        "lighthouse_report" => Some(EvidenceSource::LighthouseReport),
        "axe_report" => Some(EvidenceSource::AxeReport),
        "visual_layout" => Some(EvidenceSource::VisualLayout),
        _ => None,
    }
}

const fn page_type_label(page_type: PageType) -> &'static str {
    match page_type {
        PageType::Homepage => "homepage",
        PageType::Auth => "auth",
        PageType::Legal => "legal",
        PageType::Contact => "contact",
        PageType::Support => "support",
        PageType::Form => "form",
        PageType::Article => "article",
        PageType::Listing => "listing",
        PageType::Unknown => "unknown",
    }
}

fn page_type_from_label(label: &str) -> Option<PageType> {
    match label {
        "homepage" => Some(PageType::Homepage),
        "auth" => Some(PageType::Auth),
        "legal" => Some(PageType::Legal),
        "contact" => Some(PageType::Contact),
        "support" => Some(PageType::Support),
        "form" => Some(PageType::Form),
        "article" => Some(PageType::Article),
        "listing" => Some(PageType::Listing),
        "unknown" => Some(PageType::Unknown),
        _ => None,
    }
}

const fn page_status_label(status: PageCrawlStatus) -> &'static str {
    match status {
        PageCrawlStatus::Investigated => "investigated",
        PageCrawlStatus::PartiallyInvestigated => "partially_investigated",
        PageCrawlStatus::ReusedEvidence => "reused_evidence",
        PageCrawlStatus::SkippedBudget => "skipped_budget",
        PageCrawlStatus::Excluded => "excluded",
        PageCrawlStatus::Unreachable => "unreachable",
        PageCrawlStatus::Unknown => "unknown",
    }
}

fn page_status_from_label(label: &str) -> Option<PageCrawlStatus> {
    match label {
        "investigated" => Some(PageCrawlStatus::Investigated),
        "partially_investigated" => Some(PageCrawlStatus::PartiallyInvestigated),
        "reused_evidence" => Some(PageCrawlStatus::ReusedEvidence),
        "skipped_budget" => Some(PageCrawlStatus::SkippedBudget),
        "excluded" => Some(PageCrawlStatus::Excluded),
        "unreachable" => Some(PageCrawlStatus::Unreachable),
        "unknown" => Some(PageCrawlStatus::Unknown),
        _ => None,
    }
}

const fn resource_kind_label(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Script => "script",
        ResourceKind::Stylesheet => "stylesheet",
        ResourceKind::Image => "image",
        ResourceKind::Font => "font",
        ResourceKind::Manifest => "manifest",
    }
}

fn resource_kind_from_label(label: &str) -> Option<ResourceKind> {
    match label {
        "script" => Some(ResourceKind::Script),
        "stylesheet" => Some(ResourceKind::Stylesheet),
        "image" => Some(ResourceKind::Image),
        "font" => Some(ResourceKind::Font),
        "manifest" => Some(ResourceKind::Manifest),
        _ => None,
    }
}

const fn resource_status_label(status: ResourceStatus) -> &'static str {
    match status {
        ResourceStatus::Fetched => "fetched",
        ResourceStatus::Failed => "failed",
        ResourceStatus::SkippedBudget => "skipped_budget",
    }
}

fn resource_status_from_label(label: &str) -> Option<ResourceStatus> {
    match label {
        "fetched" => Some(ResourceStatus::Fetched),
        "failed" => Some(ResourceStatus::Failed),
        "skipped_budget" => Some(ResourceStatus::SkippedBudget),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
