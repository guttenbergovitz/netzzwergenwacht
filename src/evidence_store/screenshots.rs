//! Content-addressed viewport and full-page screenshot persistence and comparison
//! (`netzzwergenwacht-p31`).
//!
//! Stores PNG captures separately from `EvidenceSnapshot` JSON payloads so report sizes
//! remain compact, identical captures across runs share one blob by SHA-256 digest, and
//! historical comparisons distinguish unchanged, changed, added and missing captures
//! honestly without coercing absent captures into matches.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{
    EvidenceStore, MAX_WRITE_ATTEMPTS, StoreError, WriteFailure, bounded_limit, classify,
    non_negative, rollback, unknown_value,
};
use crate::domain::redacted_url;

/// Maximum PNG payload size accepted for a single screenshot capture (5 MiB).
pub const MAX_SCREENSHOT_BYTES: usize = 5 * 1024 * 1024;

/// Standard 8-byte PNG signature required before storing screenshot bytes.
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Kind of screenshot capture attached to a page observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenshotViewportKind {
    /// Initial visible viewport capture.
    Viewport,
    /// Full scrolled document capture.
    FullPage,
}

impl ScreenshotViewportKind {
    /// Stable `snake_case` storage label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewport => "viewport",
            Self::FullPage => "full_page",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            "viewport" => Some(Self::Viewport),
            "full_page" => Some(Self::FullPage),
            _ => None,
        }
    }
}

/// Metadata for a stored evidence-linked screenshot capture (PNG bytes loaded separately).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenshotRecord {
    /// Run identifier producing this capture.
    pub run_id: String,
    /// Redacted page URL (query secrets and fragments stripped).
    pub url: String,
    /// Viewport or full-page capture kind.
    pub viewport_kind: ScreenshotViewportKind,
    /// Lowercase hexadecimal SHA-256 digest of the PNG bytes.
    pub sha256: String,
    /// Exact byte length of the PNG payload.
    pub byte_len: usize,
    /// Captured width in pixels.
    pub width: u32,
    /// Captured height in pixels.
    pub height: u32,
    /// Capture timestamp (Unix seconds).
    pub captured_at_unix_secs: i64,
}

/// Input metadata supplied when saving a new screenshot capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenshotMeta<'a> {
    /// Run identifier producing this capture.
    pub run_id: &'a str,
    /// Page URL (redacted automatically before persistence).
    pub url: &'a str,
    /// Viewport or full-page capture kind.
    pub viewport_kind: ScreenshotViewportKind,
    /// Captured width in pixels.
    pub width: u32,
    /// Captured height in pixels.
    pub height: u32,
    /// Capture timestamp (Unix seconds).
    pub captured_at_unix_secs: i64,
}

/// Honest outcome comparing one `(url, viewport_kind)` capture between two runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ScreenshotDiffStatus {
    /// Both runs captured byte-identical PNGs.
    Unchanged {
        /// Shared SHA-256 digest.
        sha256: String,
    },
    /// Both runs captured PNGs whose SHA-256 digests differ.
    Changed {
        /// Baseline PNG digest.
        baseline_sha256: String,
        /// Current PNG digest.
        current_sha256: String,
        /// Signed payload size delta (`current - baseline`).
        byte_delta: i64,
    },
    /// Capture exists only in the current run.
    Added {
        /// Current PNG digest.
        current_sha256: String,
    },
    /// Capture existed in the baseline run but was not captured in the current run.
    MissingInCurrent {
        /// Baseline PNG digest.
        baseline_sha256: String,
    },
}

/// Historical screenshot comparison entry for a single page and viewport kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenshotDiffEntry {
    /// Redacted page URL.
    pub url: String,
    /// Viewport or full-page capture kind.
    pub viewport_kind: ScreenshotViewportKind,
    /// Comparison outcome.
    pub status: ScreenshotDiffStatus,
}

fn validate_png(bytes: &[u8]) -> Result<String, StoreError> {
    if bytes.is_empty() || bytes.len() > MAX_SCREENSHOT_BYTES {
        return Err(StoreError::Database(format!(
            "screenshot byte length {} exceeds allowed bounds (1..={MAX_SCREENSHOT_BYTES})",
            bytes.len()
        )));
    }
    if bytes.len() < PNG_MAGIC.len() || &bytes[..PNG_MAGIC.len()] != PNG_MAGIC {
        return Err(StoreError::Database(
            "screenshot payload is not a valid PNG image".into(),
        ));
    }
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

impl EvidenceStore {
    /// Validates and persists a PNG screenshot using content-addressed SHA-256 deduplication.
    ///
    /// Returns the computed lowercase hexadecimal SHA-256 digest. Identical PNG bytes across
    /// runs share one row in `screenshot_blobs`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PNG validation fails, the payload exceeds
    /// [`MAX_SCREENSHOT_BYTES`], or database persistence fails.
    pub async fn save_screenshot(
        &self,
        meta: ScreenshotMeta<'_>,
        png_bytes: &[u8],
    ) -> Result<String, StoreError> {
        let sha256 = validate_png(png_bytes)?;
        let clean_url = redacted_url(meta.url);
        let _permit =
            self.write_slots.acquire().await.map_err(|_| {
                StoreError::Database("evidence store write semaphore closed".into())
            })?;
        let connection = self.database.connect()?;
        let mut attempt = 0;

        loop {
            attempt += 1;
            match write_screenshot_once(&connection, meta, &clean_url, &sha256, png_bytes).await {
                Ok(()) => return Ok(sha256),
                Err(WriteFailure::Retryable) if attempt < MAX_WRITE_ATTEMPTS => {
                    let backoff = Duration::from_millis(u64::from(1u32 << attempt.min(5)));
                    tokio::time::sleep(backoff).await;
                }
                Err(WriteFailure::Retryable) => {
                    return Err(StoreError::WriteConflict { attempts: attempt });
                }
                Err(WriteFailure::Permanent(error)) => return Err(error),
                Err(WriteFailure::Cancelled) => {
                    return Err(StoreError::Database("screenshot write cancelled".into()));
                }
                Err(WriteFailure::DuplicateRun) => {
                    return Err(StoreError::Database(
                        "unexpected duplicate key during screenshot write".into(),
                    ));
                }
            }
        }
    }

    /// Loads screenshot metadata and raw PNG bytes for `(run_id, url, viewport_kind)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when querying fails or stored metadata is invalid.
    pub async fn load_screenshot(
        &self,
        run_id: &str,
        url: &str,
        viewport_kind: ScreenshotViewportKind,
    ) -> Result<Option<(ScreenshotRecord, Vec<u8>)>, StoreError> {
        let clean_url = redacted_url(url);
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT s.sha256, b.byte_len, s.width, s.height, s.captured_at_unix_secs, b.png_bytes
                 FROM run_screenshots s
                 JOIN screenshot_blobs b ON b.sha256 = s.sha256
                 WHERE s.run_id = ?1 AND s.url = ?2 AND s.viewport_kind = ?3",
                (run_id, clean_url.as_str(), viewport_kind.as_str()),
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };
        let sha256: String = row.get(0)?;
        let byte_len = non_negative(&row, 1)?;
        let width_raw: i64 = row.get(2)?;
        let height_raw: i64 = row.get(3)?;
        let captured_at_unix_secs: i64 = row.get(4)?;
        let png_bytes: Vec<u8> = row.get(5)?;
        let width = u32::try_from(width_raw)
            .map_err(|_| StoreError::Database(format!("invalid screenshot width: {width_raw}")))?;
        let height = u32::try_from(height_raw).map_err(|_| {
            StoreError::Database(format!("invalid screenshot height: {height_raw}"))
        })?;
        Ok(Some((
            ScreenshotRecord {
                run_id: run_id.to_owned(),
                url: clean_url,
                viewport_kind,
                sha256,
                byte_len: usize::try_from(byte_len).unwrap_or(0),
                width,
                height,
                captured_at_unix_secs,
            },
            png_bytes,
        )))
    }

    /// Lists screenshot metadata entries for `run_id`, bounded by `limit`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when querying fails or stored labels are unrecognised.
    pub async fn list_run_screenshots(
        &self,
        run_id: &str,
        limit: usize,
    ) -> Result<Vec<ScreenshotRecord>, StoreError> {
        let cap = bounded_limit(limit);
        let connection = self.database.connect()?;
        let mut rows = connection
            .query(
                "SELECT s.url, s.viewport_kind, s.sha256, b.byte_len, s.width, s.height, s.captured_at_unix_secs
                 FROM run_screenshots s
                 JOIN screenshot_blobs b ON b.sha256 = s.sha256
                 WHERE s.run_id = ?1
                 ORDER BY s.url ASC, s.viewport_kind ASC
                 LIMIT ?2",
                (run_id, cap),
            )
            .await?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await? {
            let url: String = row.get(0)?;
            let kind_label: String = row.get(1)?;
            let viewport_kind = ScreenshotViewportKind::from_label(&kind_label)
                .ok_or_else(|| unknown_value("viewport_kind", &kind_label))?;
            let sha256: String = row.get(2)?;
            let byte_len = non_negative(&row, 3)?;
            let width_raw: i64 = row.get(4)?;
            let height_raw: i64 = row.get(5)?;
            let captured_at_unix_secs: i64 = row.get(6)?;
            out.push(ScreenshotRecord {
                run_id: run_id.to_owned(),
                url,
                viewport_kind,
                sha256,
                byte_len: usize::try_from(byte_len).unwrap_or(0),
                width: u32::try_from(width_raw).map_err(|_| {
                    StoreError::Database(format!("invalid screenshot width: {width_raw}"))
                })?,
                height: u32::try_from(height_raw).map_err(|_| {
                    StoreError::Database(format!("invalid screenshot height: {height_raw}"))
                })?,
                captured_at_unix_secs,
            });
        }
        Ok(out)
    }

    /// Compares retained screenshots between `baseline_run_id` and `current_run_id`.
    ///
    /// Missing captures are reported explicitly as [`ScreenshotDiffStatus::Added`] or
    /// [`ScreenshotDiffStatus::MissingInCurrent`], never coerced to unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when loading either run's screenshot metadata fails.
    pub async fn compare_run_screenshots(
        &self,
        baseline_run_id: &str,
        current_run_id: &str,
        limit: usize,
    ) -> Result<Vec<ScreenshotDiffEntry>, StoreError> {
        let baseline = self.list_run_screenshots(baseline_run_id, limit).await?;
        let current = self.list_run_screenshots(current_run_id, limit).await?;

        let mut base_map: BTreeMap<(String, ScreenshotViewportKind), ScreenshotRecord> = baseline
            .into_iter()
            .map(|r| ((r.url.clone(), r.viewport_kind), r))
            .collect();
        let mut entries = Vec::new();
        for cur in current {
            let key = (cur.url.clone(), cur.viewport_kind);
            if let Some(base) = base_map.remove(&key) {
                let status = if base.sha256 == cur.sha256 {
                    ScreenshotDiffStatus::Unchanged { sha256: cur.sha256 }
                } else {
                    let base_len = i64::try_from(base.byte_len).unwrap_or(i64::MAX);
                    let cur_len = i64::try_from(cur.byte_len).unwrap_or(i64::MAX);
                    ScreenshotDiffStatus::Changed {
                        baseline_sha256: base.sha256,
                        current_sha256: cur.sha256,
                        byte_delta: cur_len.saturating_sub(base_len),
                    }
                };
                entries.push(ScreenshotDiffEntry {
                    url: cur.url,
                    viewport_kind: cur.viewport_kind,
                    status,
                });
            } else {
                entries.push(ScreenshotDiffEntry {
                    url: cur.url,
                    viewport_kind: cur.viewport_kind,
                    status: ScreenshotDiffStatus::Added {
                        current_sha256: cur.sha256,
                    },
                });
            }
        }
        for ((url, viewport_kind), base) in base_map {
            entries.push(ScreenshotDiffEntry {
                url,
                viewport_kind,
                status: ScreenshotDiffStatus::MissingInCurrent {
                    baseline_sha256: base.sha256,
                },
            });
        }
        entries.sort_by(|a, b| {
            a.url
                .cmp(&b.url)
                .then(a.viewport_kind.cmp(&b.viewport_kind))
        });
        Ok(entries)
    }
}

async fn write_screenshot_once(
    connection: &turso::Connection,
    meta: ScreenshotMeta<'_>,
    clean_url: &str,
    sha256: &str,
    png_bytes: &[u8],
) -> Result<(), WriteFailure> {
    connection.execute("BEGIN", ()).await.map_err(classify)?;
    let byte_len = i64::try_from(png_bytes.len()).unwrap_or(i64::MAX);
    if let Err(err) = connection
        .execute(
            "INSERT OR IGNORE INTO screenshot_blobs (sha256, byte_len, png_bytes)
             VALUES (?1, ?2, ?3)",
            (sha256, byte_len, png_bytes.to_vec()),
        )
        .await
    {
        rollback(connection).await;
        return Err(classify(err));
    }
    if let Err(err) = connection
        .execute(
            "INSERT OR REPLACE INTO run_screenshots
                (run_id, url, viewport_kind, sha256, width, height, captured_at_unix_secs)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            (
                meta.run_id,
                clean_url,
                meta.viewport_kind.as_str(),
                sha256,
                i64::from(meta.width),
                i64::from(meta.height),
                meta.captured_at_unix_secs,
            ),
        )
        .await
    {
        rollback(connection).await;
        return Err(classify(err));
    }
    if let Err(err) = connection.execute("COMMIT", ()).await {
        rollback(connection).await;
        return Err(classify(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nzw-shot-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("evidence.db")
    }

    fn fake_png(tag: &[u8]) -> Vec<u8> {
        let mut out = PNG_MAGIC.to_vec();
        out.extend_from_slice(tag);
        out
    }

    async fn save(
        store: &EvidenceStore,
        run_id: &str,
        url: &str,
        viewport_kind: ScreenshotViewportKind,
        bytes: &[u8],
    ) -> Result<String, StoreError> {
        store
            .save_screenshot(
                ScreenshotMeta {
                    run_id,
                    url,
                    viewport_kind,
                    width: 1280,
                    height: 720,
                    captured_at_unix_secs: 1_700_000_000,
                },
                bytes,
            )
            .await
    }

    #[tokio::test]
    async fn rejects_invalid_png_and_redacts_urls() {
        let path = temp_store_path("redact");
        let store = EvidenceStore::open(&path).await.unwrap();
        assert!(
            save(
                &store,
                "r1",
                "https://example.org/",
                ScreenshotViewportKind::Viewport,
                b"not-a-png"
            )
            .await
            .is_err()
        );
        let png = fake_png(b"home-v1");
        let _ = save(
            &store,
            "r1",
            "https://example.org/?token=secret123#frag",
            ScreenshotViewportKind::Viewport,
            &png,
        )
        .await
        .unwrap();
        let (rec, loaded) = store
            .load_screenshot(
                "r1",
                "https://example.org/?token=secret123#frag",
                ScreenshotViewportKind::Viewport,
            )
            .await
            .unwrap()
            .unwrap();
        assert!(!rec.url.contains("secret123") && !rec.url.contains("#frag"));
        assert_eq!(loaded, png);
        drop(store);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[tokio::test]
    async fn deduplicates_blobs_and_diffs_runs() {
        let path = temp_store_path("diff");
        let store = EvidenceStore::open(&path).await.unwrap();
        let (png_a, png_b) = (fake_png(b"home-v1"), fake_png(b"home-v2-longer"));
        let (png_c, png_d) = (fake_png(b"only-in-r1"), fake_png(b"only-in-r2"));
        let d1 = save(
            &store,
            "r1",
            "https://example.org/",
            ScreenshotViewportKind::Viewport,
            &png_a,
        )
        .await
        .unwrap();
        let d2 = save(
            &store,
            "r2",
            "https://example.org/",
            ScreenshotViewportKind::Viewport,
            &png_a,
        )
        .await
        .unwrap();
        assert_eq!(d1, d2);
        let _ = save(
            &store,
            "r1",
            "https://example.org/about",
            ScreenshotViewportKind::FullPage,
            &png_a,
        )
        .await
        .unwrap();
        let _ = save(
            &store,
            "r2",
            "https://example.org/about",
            ScreenshotViewportKind::FullPage,
            &png_b,
        )
        .await
        .unwrap();
        let _ = save(
            &store,
            "r1",
            "https://example.org/old",
            ScreenshotViewportKind::Viewport,
            &png_c,
        )
        .await
        .unwrap();
        let _ = save(
            &store,
            "r2",
            "https://example.org/new",
            ScreenshotViewportKind::Viewport,
            &png_d,
        )
        .await
        .unwrap();

        let diffs = store.compare_run_screenshots("r1", "r2", 50).await.unwrap();
        assert_eq!(diffs.len(), 4);
        assert!(diffs.iter().any(|d| d.url == "https://example.org/"
            && matches!(d.status, ScreenshotDiffStatus::Unchanged { .. })));
        assert!(diffs.iter().any(|d| d.url == "https://example.org/about"
            && matches!(
                d.status,
                ScreenshotDiffStatus::Changed { byte_delta: 7, .. }
            )));
        assert!(diffs.iter().any(|d| d.url == "https://example.org/old"
            && matches!(d.status, ScreenshotDiffStatus::MissingInCurrent { .. })));
        assert!(diffs.iter().any(|d| d.url == "https://example.org/new"
            && matches!(d.status, ScreenshotDiffStatus::Added { .. })));

        let conn = store.database.connect().unwrap();
        let mut rows = conn
            .query("SELECT COUNT(*) FROM screenshot_blobs", ())
            .await
            .unwrap();
        assert_eq!(
            rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap(),
            4
        );
        drop(store);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
