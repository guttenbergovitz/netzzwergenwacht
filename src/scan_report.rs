//! Reconnaissance scan result and its renderings.
//!
//! [`ScanReport`] is the single value a scan produces. Text, Markdown, JSON and HTML renderings
//! are derived from it alone, so a report can be shared without re-running or re-reading the
//! evidence store.

use serde::Serialize;

use crate::domain::AuditTarget;

pub mod markdown;

/// Rendered reconnaissance result, including where its evidence was retained.
#[derive(Debug, Serialize)]
pub struct ScanReport {
    /// Unique identity of this scan run.
    pub run_id: String,
    /// Application (origin) that was scanned.
    pub application: String,
    /// URL the crawl started from.
    pub seed_url: String,
    /// What the crawl covered and what it omitted.
    pub coverage: crate::discovery::CrawlCoverage,
    /// Per-page diagnostics, ordered by URL.
    pub page_diagnostics: Vec<crate::discovery::PageDiagnostics>,
    /// Observed shared resources.
    pub resources: Vec<crate::discovery::ResourceObservation>,
    /// Findings that recur across pages.
    pub systemic_issues: Vec<crate::discovery::SystemicIssue>,
    /// Application-graph analyser results.
    pub graph_results: Vec<crate::domain::AnalyserResult>,
    /// Verdicts per quality domain, with a prioritised fix list.
    pub quality_assessment: crate::analysis::assessment::QualityAssessment,
    /// Outcome of the configured acceptance policy.
    pub acceptance: crate::config::PolicyEvaluation,
    /// Opt-in cross-origin link reachability checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_link_checks: Vec<crate::collection::ExternalLinkCheck>,
    /// Representative and anomaly-driven browser sampling accounting (ADR 0031).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_sampling: Option<crate::discovery::BrowserSamplingReport>,
    /// Where the evidence was retained, when it was.
    pub stored_at: Option<String>,
    /// Why evidence could not be retained, when it could not.
    pub store_error: Option<String>,
    /// Where the run's wall time went, so persistence cost is visible next to the scan itself.
    pub timings: ScanTimings,
}

/// Measured durations of one scan run, in milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ScanTimings {
    /// Crawl, analysis and optional instruments, up to the finished summary.
    pub execution_ms: u64,
    /// Writing the run to the evidence store, including opening it.
    pub persistence_ms: u64,
}

impl ScanReport {
    /// Renders the plain-text summary, one entry per line.
    #[must_use]
    pub fn render_lines(&self) -> Vec<String> {
        let coverage = &self.coverage;
        let resources = &coverage.resources;
        let mut lines = vec![
            format!("Reconnaissance: {}", self.application),
            format!("  Run:                 {}", self.run_id),
            String::new(),
            "COVERAGE".to_owned(),
            format!("  Discovered URLs:     {}", coverage.discovered_urls),
            format!("  Fetched:             {}", coverage.fetched_urls),
            format!("  Analysed:            {}", coverage.analysed_urls),
            format!("  Failed:              {}", coverage.failed_urls),
            format!("  Skipped (budget):    {}", coverage.skipped_budget_urls),
            format!("  Cancelled:           {}", coverage.cancelled_urls),
            format!("  Robots blocked:      {}", coverage.robots_blocked_urls),
            format!("  Robots file:         {}", coverage.robots.label()),
            format!("  Queue rejections:    {}", coverage.queue_rejections),
            format!("  Duplicate offers:    {}", coverage.duplicate_offers),
            format!(
                "  Bounds:              {} pages, depth {}",
                coverage.max_pages, coverage.max_depth
            ),
            format!(
                "  Complete:            {}",
                if coverage.complete { "yes" } else { "no" }
            ),
            String::new(),
            "RESOURCES".to_owned(),
            format!("  Discovered:          {}", resources.discovered_resources),
            format!("  Fetched:             {}", resources.fetched_resources),
            format!("  Failed:              {}", resources.failed_resources),
            format!("  Skipped (budget):    {}", resources.skipped_resources),
            format!("  Truncated:           {}", resources.truncated_resources),
            format!("  External refused:    {}", resources.external_refused),
        ];
        let payload = crate::report_html::summarise_resources(&self.resources);
        if payload.measured_count > 0 {
            lines.push(format!(
                "  Measured payload:    {} (JS: {}, CSS: {}, Img: {})",
                crate::report_html::format_bytes(payload.total_bytes),
                crate::report_html::format_bytes(payload.script_bytes),
                crate::report_html::format_bytes(payload.stylesheet_bytes),
                crate::report_html::format_bytes(payload.image_bytes),
            ));
        }
        for res in crate::report_html::prioritise_resources(&self.resources)
            .into_iter()
            .take(3)
        {
            let detail = res.byte_len.map_or_else(
                || res.error.as_deref().unwrap_or("—").to_owned(),
                crate::report_html::format_bytes,
            );
            lines.push(format!("    [{:?}] {} ({detail})", res.status, res.url));
        }
        self.push_diagnostics_lines(&mut lines);
        self.push_browser_sampling_lines(&mut lines);
        lines.push(String::new());
        lines.push(format!(
            "QUALITY ASSESSMENT: {}",
            self.quality_assessment.overall_verdict.badge()
        ));
        for dom in &self.quality_assessment.domains {
            if dom.verdict != crate::analysis::assessment::DomainVerdict::NotApplicable {
                lines.push(format!(
                    "  {:<20} {:<6} {}",
                    dom.domain.label(),
                    dom.verdict.badge(),
                    dom.rationale
                ));
            }
        }
        if !self.quality_assessment.fix_first.is_empty() {
            lines.push(String::new());
            lines.extend(format_fix_first_table(&self.quality_assessment.fix_first));
        }
        lines.push(String::new());
        lines.push(format!("ACCEPTANCE: {:?}", self.acceptance.outcome));
        for violation in &self.acceptance.violations {
            lines.push(format!("  [Violation] {violation}"));
        }
        lines.push(String::new());
        match (&self.stored_at, &self.store_error) {
            (Some(path), _) => lines.push(format!("  Evidence retained:   {path}")),
            (None, Some(error)) => lines.push(format!("  Evidence NOT stored: {error}")),
            (None, None) => lines.push("  Evidence NOT stored: no store was opened".to_owned()),
        }
        lines
    }

    /// Returns `(distinct_rule_issues, raw_finding_count)` across page and graph results.
    ///
    /// Keeps clustered root-cause counts visible alongside raw per-page totals so repeated
    /// template issues do not read as hundreds of unrelated defects.
    #[must_use]
    pub fn finding_cluster_summary(&self) -> (usize, usize) {
        let mut distinct = std::collections::BTreeSet::new();
        let mut raw = 0_usize;
        for page in &self.page_diagnostics {
            for finding in &page.findings {
                distinct.insert(finding.rule_id.as_str());
                raw += 1;
            }
        }
        for analyser in &self.graph_results {
            for finding in &analyser.findings {
                distinct.insert(finding.rule_id.as_str());
                raw += 1;
            }
        }
        (distinct.len(), raw)
    }

    fn push_browser_sampling_lines(&self, lines: &mut Vec<String>) {
        let Some(sampling) = &self.browser_sampling else {
            return;
        };
        lines.push(String::new());
        lines.push("BROWSER SAMPLING".to_owned());
        lines.push(format!(
            "  Representative:      {}",
            sampling.representative_sampled.len()
        ));
        lines.push(format!(
            "  Anomaly-driven:      {}",
            sampling.anomaly_sampled.len()
        ));
        lines.push(format!(
            "  Not deeply inspected: {}",
            sampling.not_deeply_inspected.len()
        ));
        lines.push(format!(
            "  Budget exhausted:    {}",
            if sampling.budget_exhausted {
                "yes"
            } else {
                "no"
            }
        ));
        lines.push(format!(
            "  App-wide rate valid: {}",
            if sampling.can_derive_application_rate(crate::discovery::SampleOrigin::Representative)
            {
                "yes"
            } else {
                "no"
            }
        ));
    }

    fn push_diagnostics_lines(&self, lines: &mut Vec<String>) {
        let (unique_issues, raw_findings) = self.finding_cluster_summary();
        lines.push(String::new());
        lines.push("DIAGNOSTICS".to_owned());
        lines.push(format!(
            "  Unique issues:       {unique_issues} (from {raw_findings} raw finding(s))"
        ));
        lines.push(format!(
            "  Systemic issues:     {}",
            self.systemic_issues.len()
        ));
        for issue in self.systemic_issues.iter().take(10) {
            lines.push(format!(
                "    {} on {} page(s)",
                issue.rule_id.as_str(),
                issue.affected_urls.len()
            ));
        }
        let graph_findings: Vec<_> = self
            .graph_results
            .iter()
            .flat_map(|a| a.findings.iter())
            .collect();
        lines.push(format!("  Graph findings:      {}", graph_findings.len()));
        for finding in graph_findings.iter().take(15) {
            lines.push(format!(
                "    [{:?}] {}: {}",
                finding.severity,
                finding.rule_id.as_str(),
                finding.title
            ));
        }
        let mut page_findings: Vec<_> = self
            .page_diagnostics
            .iter()
            .flat_map(|page| {
                page.findings
                    .iter()
                    .map(move |finding| (page.url.as_str(), finding))
            })
            .collect();
        page_findings.sort_by(|(left_url, left), (right_url, right)| {
            right
                .severity
                .cmp(&left.severity)
                .then_with(|| left_url.cmp(right_url))
                .then_with(|| left.rule_id.as_str().cmp(right.rule_id.as_str()))
        });
        lines.push(format!("PAGE FINDINGS: {}", page_findings.len()));
        for (url, finding) in page_findings.iter().take(10) {
            lines.push(format!(
                "  [{:?}] {} on {}: {}",
                finding.severity,
                finding.rule_id.as_str(),
                url,
                finding.title
            ));
            lines.push(format!("    {}", finding.summary));
        }
        let omitted = page_findings.len().saturating_sub(10);
        if omitted > 0 {
            lines.push(format!(
                "  {omitted} more page finding(s) omitted from text; use --format json for all."
            ));
        }
    }
}

/// Builds a unique run identity from the seed origin, nanosecond timestamp and process ID.
#[must_use]
pub fn scan_run_id(target: &AuditTarget) -> String {
    use std::hash::{Hash, Hasher};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    target.as_str().hash(&mut hasher);
    nanos.hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    format!("scan-{}-{:016x}", unix_now_secs(), hasher.finish())
}

/// Seconds since the Unix epoch, or `0` if the clock is set before it.
#[must_use]
pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Renders the prioritised fix list as a Markdown table.
#[must_use]
pub fn format_fix_first_table(
    items: &[crate::analysis::assessment::RemediationPriorityItem],
) -> Vec<String> {
    let mut lines = vec![
        "## Fix First".to_owned(),
        "| # | Severity | Rule | Issue | Pages | Verification |".to_owned(),
        "| --- | --- | --- | --- | --- | --- |".to_owned(),
    ];
    for item in items {
        lines.push(format!(
            "| {} | {:?} | `{}` | {} | {} ({}%) | {} |",
            item.rank,
            item.severity,
            item.rule_id,
            item.title.replace('|', "\\|"),
            item.affected_pages,
            item.affected_page_pct,
            item.verification_hint.replace('|', "\\|"),
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{BrowserSamplingReport, CrawlCoverage};

    #[test]
    fn renders_browser_sampling_honestly_in_text_and_markdown() {
        let report = ScanReport {
            run_id: "scan-test".to_owned(),
            application: "https://example.org".to_owned(),
            seed_url: "https://example.org/".to_owned(),
            coverage: CrawlCoverage::default(),
            page_diagnostics: Vec::new(),
            resources: Vec::new(),
            systemic_issues: Vec::new(),
            graph_results: Vec::new(),
            quality_assessment: crate::analysis::assessment::QualityAssessment {
                domains: Vec::new(),
                overall_verdict: crate::analysis::assessment::DomainVerdict::InsufficientEvidence,
                blockers: Vec::new(),
                limitations: Vec::new(),
                fix_first: Vec::new(),
            },
            acceptance: crate::config::PolicyEvaluation {
                outcome: crate::config::AcceptanceOutcome::InsufficientEvidence,
                passed: false,
                violations: Vec::new(),
                quality_assessment: None,
                waived_findings: 0,
                waived: Vec::new(),
                expired_waivers: Vec::new(),
            },
            external_link_checks: Vec::new(),
            browser_sampling: Some(BrowserSamplingReport {
                representative_sampled: vec!["https://example.org/".to_owned()],
                anomaly_sampled: vec!["https://example.org/checkout".to_owned()],
                not_deeply_inspected: vec!["https://example.org/about".to_owned()],
                budget_exhausted: true,
                session_identity: crate::discovery::CaptureSessionIdentity::default(),
            }),
            stored_at: None,
            store_error: None,
            timings: ScanTimings::default(),
        };
        let text = report.render_lines().join("\n");
        assert!(text.contains("BROWSER SAMPLING"));
        assert!(text.contains("Not deeply inspected: 1"));
        assert!(text.contains("Budget exhausted:    yes"));
        let md = markdown::render(&report);
        assert!(md.contains("### Browser sampling"));
        assert!(md.contains("| Not deeply inspected | 1 |"));
        let json = serde_json::to_value(&report).expect("serialise ScanReport");
        assert_eq!(
            json["browser_sampling"]["not_deeply_inspected"][0],
            "https://example.org/about"
        );
    }
}
