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

mod asset_graph;
mod checkpoint;
mod evaluated_rules;
mod labels;
mod lifecycle;
mod lineage;
mod records;
mod schema;
mod screenshots;

use crate::brigade::DwarfId;
use crate::discovery::{PageCrawlStatus, ResourceKind, ResourceObservation};
use crate::domain::{EvidenceRef, Severity};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use turso::{Builder, Database};

pub use self::checkpoint::CrawlCheckpoint;
pub use self::checkpoint::CrawlCheckpointEntry;
use self::checkpoint::CrawlCheckpointPayload;
pub use self::checkpoint::StagedCrawlPage;
pub use self::evaluated_rules::StoredAuditBaseline;
use self::labels::{
    confidence_from_label, confidence_label, evidence_source_from_label, evidence_source_label,
    page_status_from_label, page_status_label, page_type_from_label, page_type_label,
    resource_kind_from_label, resource_kind_label, resource_status_from_label,
    resource_status_label, robots_from_label, robots_label, severity_from_label, severity_label,
    systemic_label,
};
pub use self::records::CrawlRecord;
pub use self::records::RunVerdicts;
pub use self::records::StoredComparisonBasis;
pub use self::records::StoredCoverage;
pub use self::records::StoredDependent;
pub use self::records::StoredDwarfTotal;
pub use self::records::StoredFinding;
pub use self::records::StoredPage;
pub use self::records::StoredResourceCoverage;
pub use self::records::StoredRun;
pub use self::records::StoredSystemicIssue;
pub use self::records::StoredTrendBasis;
pub use self::records::StoredVerdicts;
use self::schema::{initialise, read_user_version};
pub use self::screenshots::{
    MAX_SCREENSHOT_BYTES, ScreenshotDiffEntry, ScreenshotDiffStatus, ScreenshotMeta,
    ScreenshotRecord, ScreenshotViewportKind, VisualPixelDiff, compute_visual_pixel_diff,
};

mod cache;
pub(crate) use self::cache::parse_cached_page_for_application;
mod read;
mod write;

/// Schema version this build creates and understands.
///
/// Migrations are forward-only: a store written by a newer build is refused
/// rather than partially understood.
pub const SCHEMA_VERSION: i64 = 18;

/// Maximum number of simultaneous write connections.
///
/// Deliberately independent of crawl concurrency: the acquisition pool can be
/// wide while the store keeps transaction pressure bounded.
const MAX_WRITE_CONNECTIONS: usize = 4;

/// Maximum attempts for one write batch before a conflict is reported.
const MAX_WRITE_ATTEMPTS: u32 = 8;

/// Maximum rows a single read operation may return.
pub const MAX_READ_ROWS: usize = 256;

/// Most findings of one run a comparison reads. A run with more is not compared.
pub const MAX_COMPARED_FINDINGS: usize = 10_000;

/// Most observed pages of one run a comparison reads. A run with more is not compared.
pub const MAX_COMPARED_PAGES: usize = 20_000;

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
    /// Persistence was rolled back because the run was cancelled before commit.
    #[error("evidence write cancelled before commit")]
    Cancelled,
    /// The store path could not be prepared.
    #[error("evidence store path is not usable: {0}")]
    Path(String),
    /// The operation did not finish before the caller's deadline.
    #[error("evidence store operation exceeded the audit deadline")]
    TimedOut,
    /// A run's verdicts could not be encoded or decoded.
    #[error("evidence verdicts could not be encoded or decoded: {0}")]
    Verdicts(String),
    /// A source excerpt could not be encoded or decoded.
    #[error("evidence excerpt could not be encoded or decoded: {0}")]
    Excerpt(String),
}

impl From<turso::Error> for StoreError {
    fn from(error: turso::Error) -> Self {
        Self::Database(error.to_string())
    }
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
            crate::persistence::ensure_private_dir(parent)
                .map_err(|error| StoreError::Path(error.to_string()))?;
        }
        let location = path
            .to_str()
            .ok_or_else(|| StoreError::Path("path is not valid UTF-8".to_owned()))?;
        let database = Builder::new_local(location)
            .build()
            .await
            .map_err(StoreError::from)?;
        initialise(&database).await?;
        let _ = crate::persistence::set_private_file_permissions(path);
        Ok(Self {
            database,
            write_slots: Arc::new(Semaphore::new(MAX_WRITE_CONNECTIONS)),
            path: Some(path.to_path_buf()),
        })
    }

    /// Opens an existing store without creating directories or running migrations.
    ///
    /// Used by read-only MCP query paths so a tool call cannot create or mutate a database.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Path`] when the file does not exist or is invalid UTF-8,
    /// and [`StoreError::SchemaTooNew`] when the file was written by a newer build.
    pub async fn open_read_only(path: &Path) -> Result<Self, StoreError> {
        if !path.is_file() {
            return Err(StoreError::Path(format!(
                "evidence database not found: {}",
                path.display()
            )));
        }
        let location = path
            .to_str()
            .ok_or_else(|| StoreError::Path("path is not valid UTF-8".to_owned()))?;
        let database = Builder::new_local(location)
            .build()
            .await
            .map_err(StoreError::from)?;
        let connection = database.connect()?;
        let version = read_user_version(&connection).await?;
        if version > SCHEMA_VERSION {
            return Err(StoreError::SchemaTooNew {
                found: version,
                supported: SCHEMA_VERSION,
            });
        }
        Ok(Self {
            database,
            write_slots: Arc::new(Semaphore::new(0)),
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
        self.record_crawl_if_not_cancelled(record, None).await
    }

    /// Persists a crawl record atomically unless `cancel` is signalled before commit.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Cancelled`] if cancelled before commit (zero rows are persisted),
    /// [`StoreError::DuplicateRun`] when `run_id` already exists, or [`StoreError::WriteConflict`]
    /// when the retry budget is exhausted.
    pub async fn record_crawl_if_not_cancelled(
        &self,
        record: CrawlRecord<'_>,
        cancel: Option<&crate::cancellation::CancellationSignal>,
    ) -> Result<(), StoreError> {
        if cancel.is_some_and(crate::cancellation::CancellationSignal::is_cancelled) {
            return Err(StoreError::Cancelled);
        }
        let _slot = self
            .write_slots
            .acquire()
            .await
            .map_err(|_| StoreError::Database("write slot unavailable".to_owned()))?;
        let connection = self.database.connect()?;

        let mut attempt = 0;
        loop {
            attempt += 1;
            match self.write_once(&connection, record, cancel).await {
                Ok(()) => break,
                Err(WriteFailure::Cancelled) => return Err(StoreError::Cancelled),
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
        // `page_validators` is a warm-scan cache, not part of the immutable run evidence graph.
        // Writing it in small transactions after the atomic run commit keeps Turso's MVCC skip
        // list bounded instead of buffering thousands of ~38 KiB cached JSON blobs in one
        // transaction (`netzzwergenwacht-1mo`).
        self.write_page_validators_batched(
            &connection,
            record.application,
            &record.summary.page_validators,
            epoch(record.recorded_at_unix_secs),
            cancel,
        )
        .await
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
        verdicts: Option<RunVerdicts<'_>>,
    ) -> Result<(), StoreError> {
        self.record_audit_report_if_not_cancelled(
            run_id,
            application,
            report,
            recorded_at_unix_secs,
            verdicts,
            None,
        )
        .await
    }

    /// Persists an [`crate::analysis::AuditReport`] atomically unless `cancel` is signalled
    /// before commit.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Cancelled`] if cancelled before commit, or another [`StoreError`]
    /// if writing fails.
    pub async fn record_audit_report_if_not_cancelled(
        &self,
        run_id: &str,
        application: &str,
        report: &crate::analysis::AuditReport,
        recorded_at_unix_secs: u64,
        verdicts: Option<RunVerdicts<'_>>,
        cancel: Option<&crate::cancellation::CancellationSignal>,
    ) -> Result<(), StoreError> {
        let summary = audit_report_to_summary(report);
        self.record_crawl_if_not_cancelled(
            CrawlRecord {
                run_id,
                application,
                summary: &summary,
                recorded_at_unix_secs,
                verdicts,
            },
            cancel,
        )
        .await?;
        let mut evaluated: Vec<String> = report
            .analysers
            .iter()
            .flat_map(|a| a.checks.iter())
            .filter_map(|check| match check {
                crate::domain::CheckStatus::Passed { rule_id, .. }
                | crate::domain::CheckStatus::Failed { rule_id, .. } => Some(rule_id.to_string()),
                crate::domain::CheckStatus::Skipped { .. }
                | crate::domain::CheckStatus::Unavailable { .. } => None,
            })
            .collect();
        evaluated.sort();
        evaluated.dedup();
        self.save_run_evaluated_rules(run_id, &evaluated).await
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
        CollectorOutcome::Unavailable { .. } => (PageCrawlStatus::Unreachable, None, 0, 0),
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
        recovery_errors: Vec::new(),
        browser_sampling: None,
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
            deadline_reached: false,
            cancelled_by_request: false,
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
                fingerprint: f.fingerprint.clone(),
            });
        }
    }

    (findings, totals, (passed, failed, skipped, unavailable))
}

impl EvidenceStore {}

/// Lets the runtime run other tasks, including the audit deadline's timer, between rows.
///
/// The store answers in-process, so its awaits usually complete without suspending. A large
/// write would otherwise run to the end before a deadline could cancel it.
async fn yield_point() {
    tokio::task::yield_now().await;
}

async fn insert_page_validators(
    connection: &turso::Connection,
    application: &str,
    validators: &[crate::discovery::PageValidator],
    recorded_at_unix_secs: i64,
) -> Result<(), WriteFailure> {
    let mut stmt_page_validators = connection
        .prepare(
            "INSERT INTO page_validators (application, url, etag, last_modified, cached_page_json, recorded_at_unix_secs)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(application, url) DO UPDATE SET
                   etag = excluded.etag,
                   last_modified = excluded.last_modified,
                   cached_page_json = excluded.cached_page_json,
                   recorded_at_unix_secs = excluded.recorded_at_unix_secs",
        )
        .await
        .map_err(classify)?;
    let mut stmt_touch_validator = connection
        .prepare(
            "UPDATE page_validators
                SET etag = COALESCE(?3, etag),
                    last_modified = COALESCE(?4, last_modified),
                    recorded_at_unix_secs = ?5
              WHERE application = ?1 AND url = ?2 AND cached_page_json IS NOT NULL",
        )
        .await
        .map_err(classify)?;
    for v in validators {
        yield_point().await;
        if v.preserve_cached_page && v.cached_page.is_none() {
            let touched = stmt_touch_validator
                .execute((
                    application,
                    v.url.as_str(),
                    v.etag.as_deref(),
                    v.last_modified.as_deref(),
                    recorded_at_unix_secs,
                ))
                .await
                .map_err(classify)?;
            if touched > 0 {
                continue;
            }
        }
        let cached_json = if let Some(raw) = v.preencoded_cached_page_json.as_deref() {
            Some(std::borrow::Cow::Borrowed(raw))
        } else {
            v.cached_page
                .as_ref()
                .and_then(|page| serde_json::to_string(page).ok())
                .map(std::borrow::Cow::Owned)
        };
        stmt_page_validators
            .execute((
                application,
                v.url.as_str(),
                v.etag.as_deref(),
                v.last_modified.as_deref(),
                cached_json.as_deref(),
                recorded_at_unix_secs,
            ))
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
    let mut stmt_graph_results = connection
        .prepare(
            "INSERT INTO graph_results (run_id, dwarf_id, payload_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(run_id, dwarf_id) DO UPDATE SET payload_json = excluded.payload_json",
        )
        .await
        .map_err(classify)?;
    for analyser in graph_results {
        yield_point().await;
        let payload_json = serde_json::to_string(analyser).map_err(|err| {
            WriteFailure::Permanent(StoreError::Database(format!(
                "failed to serialise graph_results: {err}"
            )))
        })?;
        stmt_graph_results
            .execute((run_id, analyser.dwarf_id.display_name(), payload_json))
            .await
            .map_err(classify)?;
    }
    Ok(())
}

/// Internal classification of a failed write attempt.
enum WriteFailure {
    /// The caller cancelled the run before commit; the transaction was rolled back.
    Cancelled,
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

#[cfg(test)]
mod tests;
