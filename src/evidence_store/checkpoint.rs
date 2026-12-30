//! Crawl checkpoint types.

/// Resumable crawl frontier/visited checkpoint persisted in [`super::EvidenceStore`].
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
pub(super) struct CrawlCheckpointPayload {
    #[serde(default)]
    pub(super) frontier_entries: Vec<CrawlCheckpointEntry>,
    #[serde(default)]
    pub(super) in_flight_entries: Vec<CrawlCheckpointEntry>,
}

/// Completed page evidence persisted during an in-progress crawl so a resumed run
/// can reconstruct it without re-fetching (`netzzwergenwacht-wi8`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StagedCrawlPage {
    /// Normalised page URL.
    pub url: String,
    /// Link-following depth from the seed.
    pub depth: usize,
    /// Classified page type label (`page_type_label`).
    pub page_type: crate::discovery::PageType,
    /// Crawl status label (`page_status_label`).
    pub status: crate::discovery::PageCrawlStatus,
    /// Observed HTTP status code, if any.
    pub http_status: Option<u16>,
    /// Compact serialised [`crate::discovery::CachedPageEvidence`] JSON.
    pub cached_page_json: String,
    /// Observed `ETag` validator, if any.
    pub etag: Option<String>,
    /// Observed `Last-Modified` validator, if any.
    pub last_modified: Option<String>,
    /// Unix timestamp when the page was staged.
    pub recorded_at_unix_secs: i64,
}
