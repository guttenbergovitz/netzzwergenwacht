//! Schema creation and forward-only migrations.

use std::fmt::Write as _;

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

    // Apply journal and foreign-key pragmas on every open path, including already-current
    // databases, so reopened stores always run in MVCC mode (ADR 0033).
    let mut mode = connection
        .query("PRAGMA journal_mode = 'mvcc'", ())
        .await
        .map_err(StoreError::from)?;
    while mode.next().await.map_err(StoreError::from)?.is_some() {}
    connection
        .execute("PRAGMA foreign_keys = ON", ())
        .await
        .map_err(StoreError::from)?;

    if found == SCHEMA_VERSION {
        return Ok(());
    }
    let mut version = found;
    let mut batch = String::from("BEGIN;\n");
    for (index, migration) in MIGRATIONS.iter().enumerate() {
        let target = i64::try_from(index + 1).unwrap_or(i64::MAX);
        if version < target {
            batch.push_str(migration);
            batch.push('\n');
            version = target;
        }
    }
    let _ = writeln!(batch, "PRAGMA user_version = {version};\nCOMMIT;");
    connection
        .execute_batch(&batch)
        .await
        .map_err(StoreError::from)?;
    Ok(())
}

/// Every migration in order. The position is the schema version it brings the store to, so
/// adding one means appending here and raising `SCHEMA_VERSION`.
pub(super) const MIGRATIONS: [&str; 18] = [
    SCHEMA_V1,
    MIGRATION_V2,
    MIGRATION_V3,
    MIGRATION_V4,
    MIGRATION_V5,
    MIGRATION_V6,
    MIGRATION_V7,
    MIGRATION_V8,
    MIGRATION_V9,
    MIGRATION_V10,
    MIGRATION_V11,
    MIGRATION_V12,
    MIGRATION_V13,
    MIGRATION_V14,
    MIGRATION_V15,
    MIGRATION_V16,
    MIGRATION_V17,
    MIGRATION_V18,
];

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

/// Keeps the identity of each finding, which with its rule and page tells a finding apart from
/// another of the same rule on the same page. Nullable: a run recorded before this migration has
/// no identities, and an empty one would claim a finding that has none.
pub(super) const MIGRATION_V11: &str = "
ALTER TABLE page_findings ADD COLUMN fingerprint TEXT;
";

/// Separate probe lineage graph tables (ADR 0057) keeping goals, intents, hypotheses,
/// decisions and snapshot anchors distinct without mutating `EvidenceSnapshot`.
pub(super) const MIGRATION_V12: &str = "
CREATE TABLE IF NOT EXISTS lineage_nodes (
    node_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    origin TEXT NOT NULL,
    mission_id TEXT NOT NULL,
    content_hash TEXT,
    created_at_unix_secs INTEGER NOT NULL,
    updated_at_unix_secs INTEGER NOT NULL,
    content_version INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS lineage_nodes_by_mission ON lineage_nodes(mission_id, kind);

CREATE TABLE IF NOT EXISTS lineage_edges (
    from_node_id TEXT NOT NULL REFERENCES lineage_nodes(node_id) ON DELETE CASCADE,
    to_node_id TEXT NOT NULL REFERENCES lineage_nodes(node_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    content_hash TEXT,
    PRIMARY KEY (from_node_id, to_node_id, kind)
);
CREATE INDEX IF NOT EXISTS lineage_edges_by_target ON lineage_edges(to_node_id, kind);
";

/// Moves `crawl_checkpoints` into versioned migrations so checkpoint writes never execute
/// DDL on the hot path (ADR 0039).
pub(super) const MIGRATION_V13: &str = "
CREATE TABLE IF NOT EXISTS crawl_checkpoints (
    application TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    frontier_json TEXT NOT NULL,
    visited_urls_json TEXT NOT NULL,
    updated_at_unix_secs INTEGER NOT NULL
);
";

/// Schema v14 adds `staged_crawl_pages` so interrupted crawls can commit completed page
/// evidence atomically in small batches and reconstruct prior pages without re-fetching them
/// (`netzzwergenwacht-wi8`, ADR 0039).
pub(super) const MIGRATION_V14: &str = "
CREATE TABLE IF NOT EXISTS staged_crawl_pages (
    application TEXT NOT NULL,
    run_id TEXT NOT NULL,
    url TEXT NOT NULL,
    depth INTEGER NOT NULL,
    page_type TEXT NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    cached_page_json TEXT NOT NULL,
    etag TEXT,
    last_modified TEXT,
    recorded_at_unix_secs INTEGER NOT NULL,
    PRIMARY KEY (application, run_id, url)
);
";

/// Schema v15 adds durable finding lifecycle and immutable transition history tables (ADR 0066).
pub(super) const MIGRATION_V15: &str = "
CREATE TABLE IF NOT EXISTS finding_lifecycle (
    application TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    state TEXT NOT NULL,
    evidence_version INTEGER NOT NULL,
    updated_at_unix_secs INTEGER NOT NULL,
    PRIMARY KEY (application, finding_id)
);
CREATE INDEX IF NOT EXISTS finding_lifecycle_by_state
    ON finding_lifecycle(application, state);

CREATE TABLE IF NOT EXISTS finding_lifecycle_history (
    application TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_ref TEXT NOT NULL,
    evidence_version INTEGER NOT NULL,
    recorded_at_unix_secs INTEGER NOT NULL,
    note TEXT,
    external_ref TEXT,
    unverified_reason TEXT,
    PRIMARY KEY (application, finding_id, seq),
    FOREIGN KEY (application, finding_id)
        REFERENCES finding_lifecycle(application, finding_id) ON DELETE CASCADE
);
";

/// Schema v16 adds cross-run Asset Graph tables and `targets_asset` anchors (ADR 0065).
pub(super) const MIGRATION_V16: &str = "
CREATE TABLE IF NOT EXISTS asset_nodes (
    node_id TEXT PRIMARY KEY,
    application TEXT NOT NULL,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    canonical_key TEXT NOT NULL,
    first_seen_run_id TEXT NOT NULL,
    last_seen_run_id TEXT NOT NULL,
    evidence_snapshot_id TEXT,
    content_hash TEXT,
    updated_at_unix_secs INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS asset_nodes_by_app_state
    ON asset_nodes(application, state, kind);

CREATE TABLE IF NOT EXISTS asset_edges (
    from_node_id TEXT NOT NULL REFERENCES asset_nodes(node_id) ON DELETE CASCADE,
    to_node_id TEXT NOT NULL REFERENCES asset_nodes(node_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    last_seen_run_id TEXT NOT NULL,
    PRIMARY KEY (from_node_id, to_node_id, kind)
);
CREATE INDEX IF NOT EXISTS asset_edges_by_target ON asset_edges(to_node_id, kind);

CREATE TABLE IF NOT EXISTS targets_asset (
    lineage_node_id TEXT NOT NULL,
    asset_node_id TEXT NOT NULL REFERENCES asset_nodes(node_id) ON DELETE CASCADE,
    mission_id TEXT NOT NULL,
    PRIMARY KEY (lineage_node_id, asset_node_id)
);
CREATE INDEX IF NOT EXISTS targets_asset_by_asset ON targets_asset(asset_node_id);
";

/// Schema v17 adds content-addressed screenshot blobs and run links (`netzzwergenwacht-p31`).
pub(super) const MIGRATION_V17: &str = "
CREATE TABLE IF NOT EXISTS screenshot_blobs (
    sha256 TEXT PRIMARY KEY,
    byte_len INTEGER NOT NULL,
    png_bytes BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS run_screenshots (
    run_id TEXT NOT NULL,
    url TEXT NOT NULL,
    viewport_kind TEXT NOT NULL,
    sha256 TEXT NOT NULL REFERENCES screenshot_blobs(sha256) ON DELETE CASCADE,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    captured_at_unix_secs INTEGER NOT NULL,
    PRIMARY KEY (run_id, url, viewport_kind)
);
CREATE INDEX IF NOT EXISTS run_screenshots_by_sha ON run_screenshots(sha256);
";

/// Schema v18 persists evaluated rule IDs per run so `nzw verify --latest` can classify
/// absent findings honestly without requiring a baseline JSON file on disk.
pub(super) const MIGRATION_V18: &str = "
CREATE TABLE IF NOT EXISTS run_evaluated_rules (
    run_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    PRIMARY KEY (run_id, rule_id)
);
CREATE INDEX IF NOT EXISTS run_evaluated_rules_by_rule ON run_evaluated_rules(rule_id);
";
