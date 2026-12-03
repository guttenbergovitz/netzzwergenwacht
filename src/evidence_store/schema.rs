//! Schema creation and forward-only migrations.

use turso::Database;

use super::{SCHEMA_VERSION, StoreError};

pub(super) async fn initialise(database: &Database) -> Result<(), StoreError> {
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
    if version < 9 {
        connection
            .execute_batch(MIGRATION_V9)
            .await
            .map_err(StoreError::from)?;
        version = 9;
    }
    if version < 10 {
        connection
            .execute_batch(MIGRATION_V10)
            .await
            .map_err(StoreError::from)?;
        version = 10;
    }
    connection
        .execute(format!("PRAGMA user_version = {version}"), ())
        .await
        .map_err(StoreError::from)?;
    Ok(())
}

pub(super) async fn read_user_version(connection: &turso::Connection) -> Result<i64, StoreError> {
    let mut rows = connection.query("PRAGMA user_version", ()).await?;
    let version = match rows.next().await? {
        Some(row) => row.get::<i64>(0)?,
        None => 0,
    };
    Ok(version)
}

pub(super) const SCHEMA_V1: &str = "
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
pub(super) const MIGRATION_V2: &str = "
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
pub(super) const MIGRATION_V3: &str = "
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
pub(super) const MIGRATION_V4: &str = "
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
pub(super) const MIGRATION_V5: &str = "
CREATE TABLE IF NOT EXISTS graph_results (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    dwarf_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (run_id, dwarf_id)
);
";

/// Schema v6 adds `page_validators` for conditional HTTP re-crawl caching.
pub(super) const MIGRATION_V6: &str = "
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
pub(super) const MIGRATION_V7: &str = "
ALTER TABLE page_validators ADD COLUMN cached_page_json TEXT;
";

/// Schema v8 persists `content_signals`, `content_hash`, `sniffed_mime`, and `image_dimensions` on `resources`.
pub(super) const MIGRATION_V8: &str = "
ALTER TABLE resources ADD COLUMN content_signals_json TEXT;
ALTER TABLE resources ADD COLUMN content_hash TEXT;
ALTER TABLE resources ADD COLUMN sniffed_mime TEXT;
ALTER TABLE resources ADD COLUMN image_width INTEGER;
ALTER TABLE resources ADD COLUMN image_height INTEGER;
";

/// Records why a run stopped and the verdicts it was given when it was recorded.
///
/// `deadline_reached` and `cancelled_by_request` are nullable: a run recorded before this
/// migration did not capture them, and an unknown cause must not read as "no".
pub(super) const MIGRATION_V9: &str = "
ALTER TABLE runs ADD COLUMN deadline_reached INTEGER;
ALTER TABLE runs ADD COLUMN cancelled_by_request INTEGER;

CREATE TABLE IF NOT EXISTS run_verdicts (
    run_id TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    assessment_json TEXT NOT NULL,
    acceptance_json TEXT
);
";

/// Keeps the source excerpt an evidence reference was raised from, so an interface can show the
/// code behind a finding. Nullable: a reference recorded before this migration, or one that had
/// no excerpt, reads as having none.
pub(super) const MIGRATION_V10: &str = "
ALTER TABLE finding_evidence ADD COLUMN excerpt_json TEXT;
";
