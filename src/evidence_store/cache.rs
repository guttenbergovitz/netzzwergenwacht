//! Crawl checkpoints, known pages and page validators.

use super::{
    CrawlCheckpoint, CrawlCheckpointEntry, CrawlCheckpointPayload, EvidenceStore, MAX_READ_ROWS,
    StoreError, StoredPage, bounded_limit,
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
