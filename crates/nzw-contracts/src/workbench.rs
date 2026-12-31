//! Requests, responses and events of the Workbench application service.
//!
//! An interface that cannot link the engine talks to it through these types only. They carry
//! no native handle, no path and no engine type, and each is a view of what the engine already
//! decided: nothing here computes a verdict, a severity or a readiness. A field the engine did
//! not record is `None`, never a default that reads as a result.

use serde::{Deserialize, Serialize};

use crate::finding::{Confidence, FindingLifecycleStatus, Severity};
use crate::run_lifecycle::RunLifecycleState;
use crate::verdict::{AcceptanceOutcome, DomainVerdict, QualityDomain};

/// Identifies a run in the evidence store.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RunRef(pub String);

impl RunRef {
    /// The identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Crawl an application, bounded by pages and depth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRequest {
    /// Seed URL.
    pub url: String,
    /// Page budget.
    pub max_pages: usize,
    /// Link depth budget.
    pub max_depth: usize,
    /// Whether loopback and private addresses may be audited. Off unless the operator says so.
    pub allow_private: bool,
}

/// Audit a single page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRequest {
    /// Page URL.
    pub url: String,
    /// Whether loopback and private addresses may be audited. Off unless the operator says so.
    pub allow_private: bool,
}

/// What to run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunRequest {
    /// An application scan.
    Scan(ScanRequest),
    /// A single page check.
    Check(CheckRequest),
}

/// A run that was started. Events arrive on a channel the host holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunStarted {
    /// The new run's identifier; also its identifier in the evidence store.
    pub run: RunRef,
}

/// What happened during a run, as an operator would follow it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RunEvent {
    /// The run moved to a new lifecycle state.
    Lifecycle {
        /// The state it is in now.
        state: RunLifecycleState,
    },
    /// Work completed. Progress is coalesced: a consumer that falls behind misses some of these,
    /// never a lifecycle change or the end of the run.
    Progress {
        /// Units completed so far.
        completed: usize,
        /// Total units, when the run knows a bound.
        total: Option<usize>,
        /// A short note about the latest unit.
        detail: String,
    },
    /// Something an operator should know that did not stop the run.
    Warning {
        /// What happened.
        message: String,
    },
    /// The run ended. Always the last event.
    Finished {
        /// The recorded run, when it was recorded. Absent for a cancelled run, which records
        /// nothing, and when recording failed.
        run: Option<RunSummaryView>,
        /// Why the run did not complete, when it did not.
        error: Option<String>,
    },
}

/// One recorded run in a list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSummaryView {
    /// The run.
    pub run: RunRef,
    /// Application identity.
    pub application: String,
    /// Seed URL.
    pub seed_url: String,
    /// When the run was recorded, in Unix seconds.
    pub recorded_at_unix_secs: u64,
    /// Whether the crawl acquired everything it discovered.
    pub complete: bool,
    /// Discovered URLs.
    pub discovered_urls: usize,
    /// The overall verdict the run was given, when it was recorded with one.
    pub overall: Option<DomainVerdict>,
    /// The policy acceptance outcome the run was given, when a policy was evaluated.
    pub acceptance: Option<AcceptanceOutcome>,
}

/// Page counts of a run. See `CrawlCoverage` in the engine for how the counters relate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageView {
    /// Discovered URLs, including those never acquired.
    pub discovered: usize,
    /// URLs fetched afresh.
    pub fetched: usize,
    /// URLs with analysed evidence.
    pub analysed: usize,
    /// URLs whose acquisition failed.
    pub failed: usize,
    /// URLs left unacquired by a bound.
    pub skipped_budget: usize,
    /// URLs whose acquisition was in flight when the crawl was stopped.
    pub cancelled: usize,
    /// URLs refused by `robots.txt`.
    pub robots_blocked: usize,
    /// Whether the crawl acquired everything it discovered.
    pub complete: bool,
    /// Whether the crawl ended early on its budget.
    pub budget_exhausted: bool,
    /// Whether the deadline stopped acquisition; `None` when the run predates the record.
    pub deadline_reached: Option<bool>,
    /// Whether a cancellation request stopped acquisition; `None` when the run predates the
    /// record.
    pub cancelled_by_request: Option<bool>,
}

impl CoverageView {
    /// Why the crawl ended, as far as the record says.
    #[must_use]
    pub const fn stop_cause(&self) -> &'static str {
        match (self.cancelled_by_request, self.deadline_reached) {
            (Some(true), _) => "Stopped by a cancellation request.",
            (_, Some(true)) => "Stopped by the time limit.",
            (Some(false), Some(false)) if self.complete => "Ran to completion.",
            (Some(false), Some(false)) if self.budget_exhausted => {
                "Stopped by a page, depth or queue bound."
            }
            (Some(false), Some(false)) => "Ended with pages skipped or failed.",
            _ => "Why the crawl stopped was not recorded for this run.",
        }
    }
}

/// One quality domain's verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainView {
    /// The domain.
    pub domain: QualityDomain,
    /// Its verdict.
    pub verdict: DomainVerdict,
    /// Critical or high findings.
    pub critical_high: usize,
    /// Medium findings.
    pub medium: usize,
    /// Low or info findings.
    pub low_info: usize,
    /// Checks skipped or unavailable.
    pub checks_unavailable: usize,
    /// Why the domain got this verdict.
    pub rationale: String,
}

/// The policy outcome of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptanceView {
    /// The outcome.
    pub outcome: AcceptanceOutcome,
    /// What the policy found wanting.
    pub violations: Vec<String>,
    /// Findings suppressed by active waivers.
    pub waived_findings: usize,
}

/// Every verdict a run was given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictsView {
    /// The aggregate, which never hides a failure.
    pub overall: DomainVerdict,
    /// Each domain.
    pub domains: Vec<DomainView>,
    /// Blocking issues.
    pub blockers: Vec<String>,
    /// What the assessment could not establish.
    pub limitations: Vec<String>,
    /// The policy outcome, when a policy was evaluated.
    pub acceptance: Option<AcceptanceView>,
}

/// A recorded run in full.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunDetailView {
    /// The run's summary.
    pub summary: RunSummaryView,
    /// Its page counts.
    pub coverage: CoverageView,
    /// Its verdicts; `None` when it was recorded without them. They are never recomputed.
    pub verdicts: Option<VerdictsView>,
}

/// The part of an excerpt that shows the evidence, in characters from the start of the snippet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighlightView {
    /// Characters before the highlighted span.
    pub start: usize,
    /// Characters in the highlighted span.
    pub len: usize,
}

/// A bounded excerpt of the captured source that a finding was raised from: one line of an HTML
/// document, a header, a stylesheet rule. The text comes from the audited application and has
/// been cleaned for display; it is never the whole document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcerptView {
    /// Where the excerpt was taken from, such as the audited URL or a header.
    pub location: String,
    /// 1-based line in the captured source, when known.
    pub line: Option<usize>,
    /// 1-based column in the captured source, when known.
    pub column: Option<usize>,
    /// The excerpt, on one line.
    pub snippet: String,
    /// The span of the snippet that shows the evidence. Absent when the engine recorded none, or
    /// when cleaning the snippet changed it so the span no longer fits.
    pub highlight: Option<HighlightView>,
    /// What the highlighted span shows.
    pub label: Option<String>,
    /// Guidance for this excerpt.
    pub help: Option<String>,
}

/// One piece of evidence behind a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceView {
    /// Where in the captured evidence it comes from.
    pub source: String,
    /// What was observed.
    pub detail: String,
    /// The excerpt of the source, when the engine recorded one.
    pub excerpt: Option<ExcerptView>,
}

/// The waiver that suppressed a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaiverView {
    /// The justification recorded with the waiver.
    pub reason: String,
    /// When the waiver stops applying, in Unix seconds.
    pub expires_at_unix_secs: i64,
}

/// One finding of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingView {
    /// The page it was raised for.
    pub page_url: String,
    /// Its position among the findings of that page. With the run and the page it identifies the
    /// finding, and it stays the same each time the run is read.
    pub finding_index: usize,
    /// The quality domain the engine assigns the rule to.
    pub domain: QualityDomain,
    /// The theme the engine assigns the rule to.
    pub theme: crate::theme::Theme,
    /// The rule that raised it.
    pub rule_id: String,
    /// The specialist that owns the rule.
    pub dwarf: String,
    /// Impact.
    pub severity: Severity,
    /// Confidence in it.
    pub confidence: Confidence,
    /// Headline.
    pub title: String,
    /// Explanation grounded in the evidence.
    pub summary: String,
    /// Guidance, when the rule has any.
    pub remediation: Option<String>,
    /// The evidence references recorded with it, each with its source excerpt when one was
    /// recorded.
    pub evidence: Vec<EvidenceView>,
    /// The waiver that suppressed it, when the run recorded one for this finding. Absent does
    /// not mean it was not waived when the run did not record which findings were: see
    /// `waivers_recorded` where findings are read.
    pub waiver: Option<WaiverView>,
    /// Persisted remediation lifecycle state when recorded in the evidence store.
    /// `None` means no lifecycle record exists yet; it is never coerced to `Open`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_state: Option<FindingLifecycleStatus>,
}

/// The family a subresource was discovered as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKindView {
    /// JavaScript.
    Script,
    /// A stylesheet.
    Stylesheet,
    /// An image.
    Image,
    /// A font.
    Font,
    /// A web app manifest.
    Manifest,
}

/// Whether a subresource was acquired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceStatusView {
    /// Acquired; the response facts are recorded.
    Fetched,
    /// Acquisition was attempted and failed.
    Failed,
    /// Never acquired, because the deadline or the resource bound was reached.
    SkippedBudget,
}

/// What the engine recorded about one subresource. A fact the response did not show is `None`,
/// never a default: a resource that was not acquired does not claim a header was absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceView {
    /// The resource's URL.
    pub url: String,
    /// What it was discovered as.
    pub kind: ResourceKindView,
    /// Whether it was acquired.
    pub status: ResourceStatusView,
    /// The response status, when a response was received.
    pub http_status: Option<u16>,
    /// The declared `Content-Type`.
    pub content_type: Option<String>,
    /// The declared `Content-Encoding`.
    pub content_encoding: Option<String>,
    /// Bytes read from the body. A lower bound when `truncated`.
    pub byte_len: Option<u64>,
    /// The declared `Cache-Control`.
    pub cache_control: Option<String>,
    /// Whether the response carried an `ETag`.
    pub etag_present: Option<bool>,
    /// Whether the response carried `Last-Modified`.
    pub last_modified_present: Option<bool>,
    /// Whether reading stopped at the byte cap.
    pub truncated: bool,
    /// Why acquisition failed, when it did.
    pub error: Option<String>,
    /// The type recognised from the first bytes, when recognised.
    pub sniffed_mime: Option<String>,
    /// Pixel width and height read from an image header.
    pub image_dimensions: Option<(u32, u32)>,
    /// Pages that refer to this subresource, in URL order, up to [`RESOURCE_REFERRING_PAGES`].
    #[serde(default)]
    pub referring_pages: Vec<String>,
    /// Whether more pages refer to this subresource than [`referring_pages`](Self::referring_pages)
    /// lists.
    #[serde(default)]
    pub referring_pages_truncated: bool,
}

/// How many referring pages a [`ResourceView`] carries before truncating.
pub const RESOURCE_REFERRING_PAGES: usize = 20;

/// What the product overview shows: the latest recorded run and its most serious findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewView {
    /// The latest run, whichever kind it was.
    pub run: RunDetailView,
    /// Its critical findings, then its high findings, up to [`OVERVIEW_FINDINGS`] of each.
    pub serious_findings: Vec<FindingView>,
    /// Whether either list was cut at the bound, so the overview says it is not complete.
    pub serious_findings_truncated: bool,
}

/// How many critical and how many high findings the overview lists.
pub const OVERVIEW_FINDINGS: usize = 20;

/// The crawl bounds a run was recorded under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlBounds {
    /// Page budget.
    pub max_pages: usize,
    /// Link depth budget.
    pub max_depth: usize,
}

/// Why two runs cannot be compared. Findings of runs that differ in these ways would differ
/// because the audits differ, not because the product changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum NotComparable {
    /// The same run was chosen twice.
    SameRun,
    /// The baseline was recorded after the run it is compared with.
    BaselineNotOlder,
    /// The runs audited different applications.
    DifferentApplication {
        /// The baseline's application.
        baseline: String,
        /// The current run's application.
        current: String,
    },
    /// The runs started from different seed URLs.
    DifferentSeed {
        /// The baseline's seed.
        baseline: String,
        /// The current run's seed.
        current: String,
    },
    /// The runs crawled under different bounds.
    DifferentBounds {
        /// The baseline's bounds.
        baseline: CrawlBounds,
        /// The current run's bounds.
        current: CrawlBounds,
    },
    /// A run holds more findings or pages than a comparison reads, so it would be partial.
    TooLarge,
}

impl NotComparable {
    /// The words for the reason, so every interface says the same.
    #[must_use]
    pub fn words(&self) -> String {
        match self {
            Self::SameRun => "The same run was chosen twice.".to_owned(),
            Self::BaselineNotOlder => {
                "The baseline was recorded after the run it is compared with. Choose the older run as the baseline."
                    .to_owned()
            }
            Self::DifferentApplication { baseline, current } => {
                format!("The runs audited different applications: {baseline} and {current}.")
            }
            Self::DifferentSeed { baseline, current } => {
                format!("The runs started from different seeds: {baseline} and {current}.")
            }
            Self::DifferentBounds { baseline, current } => format!(
                "The runs crawled under different bounds: {} pages, depth {} against {} pages, depth {}. Their findings would differ because the audits differ.",
                baseline.max_pages, baseline.max_depth, current.max_pages, current.max_depth
            ),
            Self::TooLarge => {
                "A run holds more findings or pages than a comparison reads, so a comparison would be partial."
                    .to_owned()
            }
        }
    }
}

/// A finding in a comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingChangeView {
    /// The page.
    pub page_url: String,
    /// The rule.
    pub rule_id: String,
    /// The headline, from the newer run when the finding is in both.
    pub title: String,
    /// Severity in the baseline, when the finding is in it.
    pub before: Option<Severity>,
    /// Severity in the current run, when the finding is in it.
    pub after: Option<Severity>,
}

/// Why a finding could not be called new or resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckLimit {
    /// The page was not fully observed in the run that would have to confirm it.
    PageNotFullyObserved,
    /// The specialist had more checks unavailable in the run that would have to confirm it.
    ChecksUnavailable,
}

impl CheckLimit {
    /// The words for why a finding could not be confirmed. `run` names the run that was supposed
    /// to confirm it.
    #[must_use]
    pub fn words(self, run: &str) -> String {
        match self {
            Self::PageNotFullyObserved => format!("the {run} did not fully observe this page"),
            Self::ChecksUnavailable => {
                format!("the {run} had more checks unavailable for this specialist")
            }
        }
    }
}

/// A finding that the other run could not confirm either way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnconfirmedView {
    /// The finding.
    pub finding: FindingChangeView,
    /// Why it is unconfirmed.
    pub limit: CheckLimit,
}

/// Coverage differences observed between the baseline and current run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageDeltaView {
    /// Fully observed pages in the baseline run.
    pub baseline_observed_pages: usize,
    /// Fully observed pages in the current run.
    pub current_observed_pages: usize,
    /// Observed pages present only in the current run.
    pub pages_added: usize,
    /// Observed pages present only in the baseline run.
    pub pages_missing_in_current: usize,
    /// Total unavailable checks across specialists in the baseline run.
    pub baseline_unavailable_checks: usize,
    /// Total unavailable checks across specialists in the current run.
    pub current_unavailable_checks: usize,
    /// Whether the baseline crawl completed its discovered surface.
    pub baseline_complete: bool,
    /// Whether the current crawl completed its discovered surface.
    pub current_complete: bool,
}

/// Pixel-level comparison metrics for two decoded PNG captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualPixelDiffView {
    /// Baseline image width in pixels.
    pub baseline_width: u32,
    /// Baseline image height in pixels.
    pub baseline_height: u32,
    /// Current image width in pixels.
    pub current_width: u32,
    /// Current image height in pixels.
    pub current_height: u32,
    /// Whether the capture dimensions differ between runs.
    pub dimensions_changed: bool,
    /// Total pixel grid compared (`max(w1, w2) * max(h1, h2)`).
    pub compared_pixels: u64,
    /// Pixels differing beyond the per-channel threshold or outside the shared area.
    pub changed_pixels: u64,
    /// Fraction of changed pixels in basis points (`0..=10_000`).
    pub changed_ratio_bps: u16,
    /// Bounding box `[x, y, width, height]` enclosing differing pixels, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_bbox: Option<[u32; 4]>,
}

/// Outcome of comparing one `(url, viewport_kind)` screenshot capture across two runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ScreenshotDiffKindView {
    /// Both runs captured byte-identical PNGs.
    Unchanged,
    /// Both runs captured PNGs whose digests differ.
    Changed {
        /// Signed byte-length delta (`current - baseline`).
        byte_delta: i64,
        /// Pixel-level diff metrics, or `None` when decoding failed or exceeded bounds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pixel_diff: Option<VisualPixelDiffView>,
    },
    /// Capture exists only in the current run.
    Added,
    /// Capture existed in the baseline run but is absent from the current run.
    MissingInCurrent,
}

/// Screenshot comparison row rendered in run comparisons and sign-off views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenshotDiffView {
    /// Redacted page URL.
    pub url: String,
    /// Viewport label (`desktop`, `mobile`, `full_page`, etc.).
    pub viewport_kind: String,
    /// Outcome and optional pixel-level metrics.
    pub status: ScreenshotDiffKindView,
}

/// How the findings of two comparable runs relate.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ComparedRuns {
    /// In the current run only, on a page and for checks the baseline covered.
    pub new: Vec<FindingChangeView>,
    /// In both runs. `before` and `after` show a change of severity.
    pub persistent: Vec<FindingChangeView>,
    /// In the baseline only, on a page and for checks the current run covered.
    pub resolved: Vec<FindingChangeView>,
    /// In the baseline only, and the current run could not confirm it is gone.
    pub unverified: Vec<UnconfirmedView>,
    /// In the current run only, and the baseline could not have found it.
    pub not_previously_checked: Vec<UnconfirmedView>,
    /// Coverage differences between the two runs, when populated by the engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_delta: Option<CoverageDeltaView>,
    /// Screenshot comparison entries between the two runs, when captures exist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub screenshot_diffs: Vec<ScreenshotDiffView>,
}

/// The comparison of two recorded runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RunComparisonView {
    /// The runs differ in a way that makes their findings incomparable. Nothing is compared.
    NotComparable {
        /// Every reason found, not only the first.
        reasons: Vec<NotComparable>,
    },
    /// The runs were compared.
    Compared(ComparedRuns),
}

/// Whether an instrument the engine drives can be used on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    /// Found and usable.
    Ready,
    /// Not found. Only the runs that ask for it need it.
    Optional,
    /// Not found, and the features that need it cannot run.
    Missing,
    /// Found, but this version or platform cannot be used.
    Unsupported,
}

/// One instrument the engine drives, as found on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolView {
    /// Stable identifier, such as `chromium` or `axe`.
    pub id: String,
    /// What the instrument is called.
    pub name: String,
    /// Whether it can be used.
    pub status: ToolStatus,
    /// What was observed: the path found, the version, or what was looked for.
    pub detail: String,
    /// What to do about it. Empty when nothing needs doing.
    pub hint: String,
    /// What the instrument makes possible, so a gap reads as lost coverage and not as a pass.
    pub enables: String,
}

/// Prioritised uncovered or stale asset reported by `AssetGraph::coverage_gaps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGapView {
    /// Asset node identifier.
    pub node_id: String,
    /// Node kind label (`endpoint`, `auth_boundary`, etc.).
    pub kind: String,
    /// Observation state label (`active`, `unseen_in_latest`, etc.).
    pub state: String,
    /// Redacted canonical key.
    pub canonical_key: String,
    /// Factual reason explaining the coverage gap.
    pub reason: String,
    /// Deterministic priority score (higher = inspect sooner).
    pub priority_score: u32,
}

/// Transitive upstream impact summary for one `AssetGraph` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadiusView {
    /// Redacted canonical key (or node ID fallback) of the impacted node.
    pub root_key: String,
    /// Node kind label.
    pub kind: String,
    /// Count of distinct upstream nodes transitively reaching the root.
    pub affected_nodes: usize,
    /// Subset of `affected_nodes` that are endpoints.
    pub affected_endpoints: usize,
}

/// Compact risk and coverage summary projected from an `AssetGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TopologyRiskSummaryView {
    /// Total nodes in the asset graph.
    pub total_nodes: usize,
    /// Total structural edges in the asset graph.
    pub total_edges: usize,
    /// Discovered authentication boundary nodes (`401`/`403` routes).
    pub auth_boundaries: usize,
    /// Highest-priority coverage gaps, sorted by `priority_score` descending.
    pub top_gaps: Vec<CoverageGapView>,
    /// Highest-impact upstream blast-radius nodes, sorted by `affected_nodes` descending.
    pub top_blast_radius: Vec<BlastRadiusView>,
}

/// Summary returned by an interactive `verify_latest` replay against the newest stored baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyLatestResultView {
    /// Stored baseline run ID compared against.
    pub baseline_run_id: String,
    /// Redacted verified target URL.
    pub target_url: String,
    /// Findings confirmed absent because the rule ran cleanly.
    pub resolved: usize,
    /// Findings still reproduced.
    pub persisting: usize,
    /// Findings newly introduced on rules that ran in the baseline.
    pub new: usize,
    /// Findings whose verification could not be established.
    pub unverified: usize,
    /// Number of `finding_lifecycle` records updated in the store.
    pub lifecycle_updates: usize,
}

/// Which findings of a run to list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingQuery {
    /// Only this page, when set.
    pub page_url: Option<String>,
    /// Only this severity, when set.
    pub severity: Option<Severity>,
    /// At most this many. One read returns at most 256, however large the limit; a caller that
    /// needs more reads successive windows.
    pub limit: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_names_its_kind_on_the_wire() {
        let request = RunRequest::Scan(ScanRequest {
            url: "https://example.org/".to_owned(),
            max_pages: 10,
            max_depth: 2,
            allow_private: false,
        });
        let json = serde_json::to_value(&request).expect("serialise");
        assert_eq!(json["kind"], "scan");
        assert_eq!(
            serde_json::from_value::<RunRequest>(json).expect("deserialise"),
            request
        );
    }

    #[test]
    fn the_last_event_of_a_run_round_trips_without_inventing_a_run() {
        let event = RunEvent::Finished {
            run: None,
            error: Some("cancelled".to_owned()),
        };
        let json = serde_json::to_string(&event).expect("serialise");
        assert!(json.contains("\"event\":\"finished\""), "{json}");
        assert_eq!(
            serde_json::from_str::<RunEvent>(&json).expect("deserialise"),
            event
        );
    }

    #[test]
    fn an_unrecorded_stop_cause_stays_unknown_on_the_wire() {
        let coverage = CoverageView {
            discovered: 3,
            fetched: 3,
            analysed: 2,
            failed: 1,
            skipped_budget: 0,
            cancelled: 0,
            robots_blocked: 0,
            complete: false,
            budget_exhausted: false,
            deadline_reached: None,
            cancelled_by_request: None,
        };
        let json = serde_json::to_value(&coverage).expect("serialise");
        assert!(json["deadline_reached"].is_null() && json["cancelled_by_request"].is_null());
    }
}
