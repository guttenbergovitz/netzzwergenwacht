//! Stored record types returned by evidence store queries.

use crate::brigade::DwarfId;
use crate::discovery::{CrawlSummary, PageCrawlStatus, PageType, ResourceKind, RobotsOutcome};
use crate::domain::{Confidence, EvidenceRef, Severity};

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
    /// The verdicts the run was given, recorded with it so a later reader gets the same ones.
    pub verdicts: Option<RunVerdicts<'a>>,
}

/// The assessment and policy outcome a run was given when it was recorded.
///
/// They are stored as computed by the caller rather than recomputed on read: the policy and
/// the instruments that applied to that run are not recoverable from its stored evidence.
#[derive(Debug, Clone, Copy)]
pub struct RunVerdicts<'a> {
    /// Multi-dimensional quality assessment of the run.
    pub assessment: &'a crate::analysis::assessment::QualityAssessment,
    /// Policy acceptance outcome, when a policy was evaluated for the run.
    pub acceptance: Option<&'a crate::config::PolicyEvaluation>,
}

/// Verdicts read back from the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredVerdicts {
    /// Multi-dimensional quality assessment of the run.
    pub assessment: crate::analysis::assessment::QualityAssessment,
    /// Policy acceptance outcome, when a policy was evaluated for the run.
    pub acceptance: Option<crate::config::PolicyEvaluation>,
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
    /// Whether the crawl deadline stopped acquisition. `None` for a run recorded before the
    /// store captured it.
    pub deadline_reached: Option<bool>,
    /// Whether a cancellation request stopped acquisition. `None` for a run recorded before
    /// the store captured it.
    pub cancelled_by_request: Option<bool>,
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
    #[serde(serialize_with = "crate::domain::serialize_redacted_url_str")]
    pub page_url: String,
    /// Position of the finding within its page, stable within the stored run.
    pub finding_index: usize,
    /// Stable rule identifier.
    pub rule_id: String,
    /// Identity of the finding, when the run recorded one.
    pub fingerprint: Option<String>,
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
    #[serde(serialize_with = "crate::domain::serialize_redacted_url_str")]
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
    #[serde(serialize_with = "crate::domain::serialize_redacted_url_str")]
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

/// What a comparison of two runs needs from one of them.
///
/// It holds the findings and the facts that decide whether a missing finding is resolved or
/// merely not confirmed: which pages were fully observed and how many checks each specialist
/// could not evaluate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredComparisonBasis {
    /// The run.
    pub run: StoredRun,
    /// Page budget it was crawled under.
    pub max_pages: usize,
    /// Link depth budget it was crawled under.
    pub max_depth: usize,
    /// Pages whose evidence was fully acquired or reused, so the absence of a finding there is
    /// an observation.
    pub observed_pages: std::collections::HashSet<String>,
    /// Findings of the run, in the order page, then position.
    pub findings: Vec<StoredFinding>,
    /// Checks each specialist could not evaluate for lack of evidence.
    pub unavailable: std::collections::BTreeMap<DwarfId, usize>,
    /// Whether the run holds more findings or pages than were read, so the basis is partial.
    pub cut: bool,
}

/// What a trend needs from one run: the facts that decide whether two runs audited the same thing
/// the same way, and the counts that are plotted. Nothing here is recomputed from partial
/// evidence; the verdicts are the ones stored with the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTrendBasis {
    /// The run.
    pub run: StoredRun,
    /// Page budget it was crawled under.
    pub max_pages: usize,
    /// Link depth budget it was crawled under.
    pub max_depth: usize,
    /// Its findings by severity.
    pub findings: nzw_contracts::trend::SeverityCounts,
    /// The verdict of each domain it was recorded with, or `None` when it was recorded without
    /// verdicts.
    pub verdicts: Option<Vec<nzw_contracts::verdict::DomainVerdict>>,
    /// Pages analysed.
    pub analysed: usize,
    /// Pages discovered.
    pub discovered: usize,
    /// Whether the crawl acquired everything it discovered.
    pub complete: bool,
}
