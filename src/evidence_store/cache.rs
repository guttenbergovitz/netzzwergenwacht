//! Crawl checkpoints, known pages and page validators.

use std::path::{Path, PathBuf};

use super::{
    CrawlCheckpoint, CrawlCheckpointEntry, CrawlCheckpointPayload, EvidenceStore, MAX_READ_ROWS,
    StagedCrawlPage, StoreError, StoredPage, bounded_limit, count, page_status_from_label,
    page_status_label, page_type_from_label, page_type_label, rollback,
};

impl EvidenceStore {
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
        let _slot = self
            .write_slots
            .acquire()
            .await
            .map_err(|_| StoreError::Database("write slot unavailable".to_owned()))?;
        let connection = self.database.connect()?;
        let mut attempt = 0_u32;
        loop {
            attempt += 1;
            let result = connection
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
                        frontier_json.as_str(),
                        visited_json.as_str(),
                        checkpoint.updated_at_unix_secs,
                    ),
                )
                .await;
            match result {
                Ok(_) => return Ok(()),
                Err(error)
                    if super::is_retryable(&error) && attempt < super::MAX_WRITE_ATTEMPTS =>
                {
                    let backoff =
                        std::time::Duration::from_millis(u64::from(1u32 << attempt.min(5)));
                    tokio::time::sleep(backoff).await;
                }
                Err(error) if super::is_retryable(&error) => {
                    return Err(StoreError::WriteConflict { attempts: attempt });
                }
                Err(error) => return Err(StoreError::from(error)),
            }
        }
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
        let _slot = self
            .write_slots
            .acquire()
            .await
            .map_err(|_| StoreError::Database("write slot unavailable".to_owned()))?;
        let connection = self.database.connect()?;
        let mut attempt = 0_u32;
        loop {
            attempt += 1;
            match connection
                .execute(
                    "DELETE FROM crawl_checkpoints WHERE application = ?1",
                    [application],
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(error)
                    if super::is_retryable(&error) && attempt < super::MAX_WRITE_ATTEMPTS =>
                {
                    let backoff =
                        std::time::Duration::from_millis(u64::from(1u32 << attempt.min(5)));
                    tokio::time::sleep(backoff).await;
                }
                Err(error) if super::is_retryable(&error) => {
                    return Err(StoreError::WriteConflict { attempts: attempt });
                }
                Err(error) => return Err(StoreError::from(error)),
            }
        }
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

    /// Loads up to `limit` fresh (`<= max_age_secs`) `ETag` / `Last-Modified` validators for
    /// `application`, ordered by URL.
    ///
    /// Validators are a few hundred bytes per page, so a scan can load one for every page it may
    /// crawl; the heavier cached evidence is read per page with [`Self::cached_page`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying the store fails.
    pub async fn page_validators(
        &self,
        application: &str,
        max_age_secs: i64,
        now_unix_secs: i64,
        limit: usize,
    ) -> Result<std::collections::BTreeMap<String, crate::discovery::HttpValidators>, StoreError>
    {
        let connection = self.database.connect()?;
        let min_ts = now_unix_secs.saturating_sub(max_age_secs);
        let mut rows = connection
            .query(
                "SELECT url, etag, last_modified FROM page_validators
                 WHERE application = ?1 AND recorded_at_unix_secs >= ?2
                 ORDER BY url
                 LIMIT ?3",
                // Not `bounded_limit`: its 256-row cap is meant for heavy rows, and capping
                // these light ones silently limited warm scans to 256 reused pages.
                (application, min_ts, super::count(limit)),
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

    /// Loads the cached evidence of one page of `application`, if it was stored under the
    /// current rule set.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying the store fails.
    pub async fn cached_page(
        &self,
        application: &str,
        url: &str,
    ) -> Result<Option<crate::discovery::CachedPageEvidence>, StoreError> {
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT cached_page_json FROM page_validators
                 WHERE application = ?1 AND url = ?2",
                (application, url),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };
        Ok(row
            .get::<Option<String>>(0)?
            .and_then(|json| parse_cached_page_for_application(application, &json))
            .filter(|page| page.rules_version == crate::discovery::CACHE_RULES_VERSION))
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
                && let Some(page) = parse_cached_page_for_application(application, &json)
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

    /// Atomically persists a batch of completed crawl pages for durable recovery
    /// (`netzzwergenwacht-wi8`, `netzzwergenwacht-1hn`, ADR 0039).
    ///
    /// File-backed stores append to a disposable owner-only JSONL file under
    /// `<evidence_dir>/.staging/` and call `sync_data()` per batch, avoiding Turso MVCC
    /// write amplification and file bloat when staging rows are removed after finalisation.
    /// In-memory stores (no file path) fall back to the `staged_crawl_pages` table.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when staging I/O or fallback SQLite writes fail.
    pub async fn stage_crawl_pages(
        &self,
        application: &str,
        run_id: &str,
        pages: &[StagedCrawlPage],
    ) -> Result<(), StoreError> {
        if pages.is_empty() {
            return Ok(());
        }
        if let Some(db_path) = self.path.as_deref() {
            let staging_file = staging_file_path(db_path, application, run_id);
            let mut buf = Vec::with_capacity(pages.len().saturating_mul(256));
            for page in pages {
                serde_json::to_writer(&mut buf, page).map_err(|error| {
                    StoreError::Database(format!("failed to serialise staged page: {error}"))
                })?;
                buf.push(b'\n');
            }
            return tokio::task::spawn_blocking(move || append_staging_bytes(&staging_file, &buf))
                .await
                .map_err(|error| StoreError::Database(format!("staging task failed: {error}")))?
                .map_err(|error| {
                    StoreError::Path(format!("failed to stage crawl pages: {error}"))
                });
        }
        let _slot = self
            .write_slots
            .acquire()
            .await
            .map_err(|_| StoreError::Database("write slot unavailable".to_owned()))?;
        let connection = self.database.connect()?;
        let mut attempt = 0_u32;
        loop {
            attempt += 1;
            let result = async {
                connection.execute("BEGIN CONCURRENT", ()).await?;
                let mut stmt = connection
                    .prepare(
                        "INSERT INTO staged_crawl_pages
                         (application, run_id, url, depth, page_type, status, http_status,
                          cached_page_json, etag, last_modified, recorded_at_unix_secs)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                         ON CONFLICT(application, run_id, url) DO UPDATE SET
                           depth = excluded.depth,
                           page_type = excluded.page_type,
                           status = excluded.status,
                           http_status = excluded.http_status,
                           cached_page_json = excluded.cached_page_json,
                           etag = excluded.etag,
                           last_modified = excluded.last_modified,
                           recorded_at_unix_secs = excluded.recorded_at_unix_secs",
                    )
                    .await?;
                for page in pages {
                    super::yield_point().await;
                    stmt.execute((
                        application,
                        run_id,
                        page.url.as_str(),
                        count(page.depth),
                        page_type_label(page.page_type),
                        page_status_label(page.status),
                        page.http_status.map(i64::from),
                        page.cached_page_json.as_str(),
                        page.etag.as_deref(),
                        page.last_modified.as_deref(),
                        page.recorded_at_unix_secs,
                    ))
                    .await?;
                }
                connection.execute("COMMIT", ()).await?;
                Ok::<(), turso::Error>(())
            }
            .await;
            match result {
                Ok(()) => return Ok(()),
                Err(error)
                    if super::is_retryable(&error) && attempt < super::MAX_WRITE_ATTEMPTS =>
                {
                    rollback(&connection).await;
                    let backoff =
                        std::time::Duration::from_millis(u64::from(1u32 << attempt.min(5)));
                    tokio::time::sleep(backoff).await;
                }
                Err(error) if super::is_retryable(&error) => {
                    rollback(&connection).await;
                    return Err(StoreError::WriteConflict { attempts: attempt });
                }
                Err(error) => {
                    rollback(&connection).await;
                    return Err(StoreError::from(error));
                }
            }
        }
    }

    /// Loads previously staged pages for `(application, run_id)` in URL order.
    ///
    /// Incomplete trailing JSONL lines left by a mid-write `SIGKILL` are ignored so
    /// un-committed pages are safely re-acquired from the network (ADR 0039).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when reading staged data fails.
    pub async fn load_staged_pages(
        &self,
        application: &str,
        run_id: &str,
    ) -> Result<Vec<StagedCrawlPage>, StoreError> {
        if let Some(db_path) = self.path.as_deref() {
            let staging_file = staging_file_path(db_path, application, run_id);
            return tokio::task::spawn_blocking(move || read_staging_pages(&staging_file))
                .await
                .map_err(|error| StoreError::Database(format!("staging load failed: {error}")))?
                .map_err(|error| {
                    StoreError::Path(format!("failed to read staged pages: {error}"))
                });
        }
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT url, depth, page_type, status, http_status, cached_page_json,
                        etag, last_modified, recorded_at_unix_secs
                 FROM staged_crawl_pages
                 WHERE application = ?1 AND run_id = ?2
                 ORDER BY url",
                (application, run_id),
            )
            .await?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await? {
            let url = row.get::<String>(0)?;
            let depth_raw = row.get::<i64>(1)?;
            let page_type_raw = row.get::<String>(2)?;
            let status_raw = row.get::<String>(3)?;
            let http_status_raw = row.get::<Option<i64>>(4)?;
            let cached_page_json = row.get::<String>(5)?;
            let etag = row.get::<Option<String>>(6)?;
            let last_modified = row.get::<Option<String>>(7)?;
            let recorded_at_unix_secs = row.get::<i64>(8)?;
            let Some(page_type) = page_type_from_label(&page_type_raw) else {
                continue;
            };
            let Some(status) = page_status_from_label(&status_raw) else {
                continue;
            };
            out.push(StagedCrawlPage {
                url,
                depth: usize::try_from(depth_raw).unwrap_or(0),
                page_type,
                status,
                http_status: http_status_raw.and_then(|s| u16::try_from(s).ok()),
                cached_page_json,
                etag,
                last_modified,
                recorded_at_unix_secs,
            });
        }
        Ok(out)
    }

    /// Removes staged crawl data for `application` (optionally scoped to one `run_id`),
    /// immediately reclaiming disk space on file-backed stores.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when removing staged data fails.
    pub async fn clear_staged_pages(
        &self,
        application: &str,
        run_id: Option<&str>,
    ) -> Result<(), StoreError> {
        if let Some(db_path) = self.path.as_deref() {
            let dir = staging_dir(db_path);
            let prefix = format!("{:016x}-", fnv1a_hash(application));
            let exact = run_id.map(|id| staging_file_path(db_path, application, id));
            return tokio::task::spawn_blocking(move || {
                remove_staging_files(&dir, &prefix, exact.as_deref())
            })
            .await
            .map_err(|error| StoreError::Database(format!("staging cleanup failed: {error}")))?
            .map_err(|error| StoreError::Path(format!("failed to clear staged pages: {error}")));
        }
        let _slot = self
            .write_slots
            .acquire()
            .await
            .map_err(|_| StoreError::Database("write slot unavailable".to_owned()))?;
        let connection = self.database.connect()?;
        let mut attempt = 0_u32;
        loop {
            attempt += 1;
            let result =
                match run_id {
                    Some(id) => connection
                        .execute(
                            "DELETE FROM staged_crawl_pages WHERE application = ?1 AND run_id = ?2",
                            (application, id),
                        )
                        .await,
                    None => {
                        connection
                            .execute(
                                "DELETE FROM staged_crawl_pages WHERE application = ?1",
                                [application],
                            )
                            .await
                    }
                };
            match result {
                Ok(_) => return Ok(()),
                Err(error)
                    if super::is_retryable(&error) && attempt < super::MAX_WRITE_ATTEMPTS =>
                {
                    let backoff =
                        std::time::Duration::from_millis(u64::from(1u32 << attempt.min(5)));
                    tokio::time::sleep(backoff).await;
                }
                Err(error) if super::is_retryable(&error) => {
                    return Err(StoreError::WriteConflict { attempts: attempt });
                }
                Err(error) => return Err(StoreError::from(error)),
            }
        }
    }
}

fn fnv1a_hash(input: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in input.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn staging_dir(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(".staging")
}

fn staging_file_path(db_path: &Path, application: &str, run_id: &str) -> PathBuf {
    staging_dir(db_path).join(format!(
        "{:016x}-{:016x}.jsonl",
        fnv1a_hash(application),
        fnv1a_hash(run_id)
    ))
}

fn append_staging_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;

    if let Some(parent) = path.parent() {
        crate::persistence::ensure_private_dir(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_data()?;
    Ok(())
}

fn read_staging_pages(path: &Path) -> std::io::Result<Vec<StagedCrawlPage>> {
    use std::io::{BufRead as _, BufReader};

    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut by_url = std::collections::BTreeMap::new();
    let lines: Vec<String> = BufReader::new(file)
        .lines()
        .take_while(Result::is_ok)
        .filter_map(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .collect();
    let last_idx = lines.len().saturating_sub(1);
    for (idx, line) in lines.into_iter().enumerate() {
        match serde_json::from_str::<StagedCrawlPage>(&line) {
            Ok(page) => {
                by_url.insert(page.url.clone(), page);
            }
            Err(_err) if idx == last_idx => {
                // Ignore an incomplete trailing line left by a hard kill mid-write.
                break;
            }
            Err(err) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("corrupt staged JSONL line {}: {err}", idx + 1),
                ));
            }
        }
    }
    Ok(by_url.into_values().collect())
}

fn remove_staging_files(dir: &Path, prefix: &str, exact: Option<&Path>) -> std::io::Result<()> {
    if let Some(file) = exact {
        match std::fs::remove_file(file) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        return Ok(());
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(s) = name.to_str()
            && s.starts_with(prefix)
            && Path::new(s)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    Ok(())
}

/// Parses a persisted [`crate::discovery::CachedPageEvidence`] JSON row.
///
/// Global [`crate::domain::AuditTarget`] deserialisation enforces `PublicOnly` for untrusted
/// input. Local cache rows written by an explicit `--allow-private` crawl may legitimately
/// contain loopback or private targets; only when `application` itself requires `AllowPrivate`
/// do we re-parse `links` and `report.target` under `AllowPrivate`.
pub(crate) fn parse_cached_page_for_application(
    application: &str,
    json: &str,
) -> Option<crate::discovery::CachedPageEvidence> {
    use crate::domain::{AuditTarget, TargetPolicy};

    if let Ok(page) = serde_json::from_str::<crate::discovery::CachedPageEvidence>(json) {
        return Some(page);
    }
    if AuditTarget::parse(application, TargetPolicy::PublicOnly).is_ok()
        || AuditTarget::parse(application, TargetPolicy::AllowPrivate).is_err()
    {
        return None;
    }

    let mut value: serde_json::Value = serde_json::from_str(json).ok()?;
    let sentinel = serde_json::json!({ "url": "https://cache-reload.example.org/" });

    let mut real_links = Vec::new();
    if let Some(links) = value
        .get_mut("links")
        .and_then(serde_json::Value::as_array_mut)
    {
        for item in links.iter_mut() {
            let url = item.get("url").and_then(serde_json::Value::as_str)?;
            real_links.push(AuditTarget::parse(url, TargetPolicy::AllowPrivate).ok()?);
            *item = sentinel.clone();
        }
    }

    let mut real_resources = Vec::new();
    if let Some(resources) = value
        .get_mut("resources")
        .and_then(serde_json::Value::as_array_mut)
    {
        for item in resources.iter_mut() {
            let target_field = item.get_mut("url")?;
            let url = target_field
                .get("url")
                .and_then(serde_json::Value::as_str)?;
            real_resources.push(AuditTarget::parse(url, TargetPolicy::AllowPrivate).ok()?);
            *target_field = sentinel.clone();
        }
    }

    let mut page: crate::discovery::CachedPageEvidence = serde_json::from_value(value).ok()?;
    if !real_links.is_empty() {
        page.links = real_links;
    }
    for (res, real_url) in page.resources.iter_mut().zip(real_resources) {
        res.url = real_url;
    }
    Some(page)
}
