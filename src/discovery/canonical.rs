//! Canonical, order-independent view of a crawl result for semantic comparison.
//!
//! Two crawls of the same application should reach the same diagnosis even when they got there
//! differently: one may fetch every page, another may reuse validated evidence from a previous
//! run, or resume after an interruption. Comparing raw [`CrawlSummary`] values, or counts, either
//! fails on harmless differences or misses real ones. [`CanonicalCrawl`] keeps what the audit
//! *concluded* and drops only the fields that describe *how* it was collected.
//!
//! Normalised (non-semantic) fields, and why:
//! - Page outcome `ReusedEvidence` is read as `Investigated`: reused evidence was validated by
//!   the origin (`304`), so the page was diagnosed, just not re-downloaded.
//! - `coverage.fetched_urls`, `coverage.reused_evidence_urls` and `coverage.duplicate_offers`
//!   are zeroed: they count acquisition work, not results. `analysed_urls` is still compared.
//! - Evidence excerpts are omitted; evidence references are compared by source and locator.
//! - `recovery_errors`, per-dwarf `analysis_totals` and resource transfer metadata (bytes,
//!   encoding, cache headers) are not compared. A resource is identified by URL, kind, status,
//!   HTTP status and content hash.
//!
//! Findings of wall-clock measurements (see [`TIMING_MEASURED_RULES`]) are compared like any
//! other, because a single run cannot tell noise from a real change. Callers that compare runs
//! of the same unchanged site can remove them first with [`without_timing_findings`]; a repeated
//! measurement with a distribution is the proper fix and is not implemented yet.
//!
//! Everything else that affects a decision is compared: rule identity, fingerprint, severity,
//! affected page, evidence locators, resources and page-to-resource edges, systemic and graph
//! findings, coverage, the quality verdict per domain and the default acceptance outcome.

use std::collections::BTreeSet;

use super::{CrawlCoverage, CrawlSummary, PageCrawlStatus};

/// Rules whose verdict depends on wall-clock timing measured during the run (HTTP exchange
/// time, long tasks, CPU, Web Vitals, animation frames, heap growth). Two runs of an unchanged
/// site can legitimately disagree on them when a value sits near its threshold.
pub const TIMING_MEASURED_RULES: &[&str] = &[
    "perf.http.exchange_duration",
    "perf.js.long_tasks",
    "perf.js.cpu_execution_budget",
    "perf.js.single_script_cpu_hotspot",
    "perf.browser.core_web_vitals",
    "perf.lcp.slow_ttfb",
    "perf.lcp.slow_element_render",
    "perf.cls.layout_shift_observed",
    "perf.inp.slow_interaction",
    "perf.runtime.long_animation_frames",
    "perf.runtime.heap_and_dom_growth",
];

/// Returns `summary` without findings and systemic issues of [`TIMING_MEASURED_RULES`].
///
/// Only for comparing runs of the same site; the stripped summary is not an audit result.
#[must_use]
pub fn without_timing_findings(summary: &CrawlSummary) -> CrawlSummary {
    let timing = |rule: &str| TIMING_MEASURED_RULES.contains(&rule);
    let mut stripped = summary.clone();
    for page in &mut stripped.page_diagnostics {
        page.findings.retain(|f| !timing(f.rule_id.as_str()));
    }
    for analyser in &mut stripped.graph_results {
        analyser.findings.retain(|f| !timing(f.rule_id.as_str()));
    }
    stripped
        .systemic_issues
        .retain(|issue| !timing(issue.rule_id.as_str()));
    stripped
}

/// One finding as the gate and history see it. `page` is `None` for application-level findings.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CanonicalFinding {
    /// Page the finding was raised on; `None` for graph findings.
    pub page: Option<String>,
    /// Rule identifier.
    pub rule_id: String,
    /// Stable finding identity.
    pub fingerprint: String,
    /// Severity, as its debug name.
    pub severity: String,
    /// Evidence references as `source: locator`, sorted.
    pub evidence: Vec<String>,
}

/// A resource as `(url, kind, status, http status, content hash)`.
pub type CanonicalResource = (String, String, String, Option<u16>, Option<u64>);
/// A systemic issue as `(rule id, severity, classification, affected urls)`.
pub type CanonicalSystemic = (String, String, String, Vec<String>);

/// Order-independent semantic content of a [`CrawlSummary`]. See the module documentation for
/// which fields are normalised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalCrawl {
    /// Pages as `(url, depth, page type, outcome)`.
    pub pages: BTreeSet<(String, usize, String, String)>,
    /// Page and graph findings.
    pub findings: BTreeSet<CanonicalFinding>,
    /// Resources as `(url, kind, status, http status, content hash)`.
    pub resources: BTreeSet<CanonicalResource>,
    /// Page-to-resource edges as `(page, resource, kind)`.
    pub edges: BTreeSet<(String, String, String)>,
    /// Systemic issues as `(rule id, severity, classification, affected urls)`.
    pub systemic: BTreeSet<CanonicalSystemic>,
    /// Coverage with acquisition-only counters zeroed.
    pub coverage: CrawlCoverage,
    /// Overall quality verdict followed by `domain=verdict` for every domain.
    pub verdicts: Vec<String>,
    /// Acceptance outcome under the default policy.
    pub acceptance: String,
}

impl CanonicalCrawl {
    /// Builds the canonical view of `summary`.
    #[must_use]
    pub fn of(summary: &CrawlSummary) -> Self {
        let pages = summary
            .pages
            .iter()
            .map(|p| {
                let outcome = match p.status {
                    PageCrawlStatus::ReusedEvidence => PageCrawlStatus::Investigated,
                    other => other,
                };
                (
                    p.url.as_str().to_owned(),
                    p.depth,
                    format!("{:?}", p.page_type),
                    format!("{outcome:?}"),
                )
            })
            .collect();

        let findings = canonical_findings(summary);

        let resources = summary
            .resources
            .iter()
            .map(|r| {
                (
                    r.url.clone(),
                    format!("{:?}", r.kind),
                    format!("{:?}", r.status),
                    r.http_status,
                    r.content_hash,
                )
            })
            .collect();
        let edges = summary
            .page_resources
            .iter()
            .map(|e| {
                (
                    e.page_url.clone(),
                    e.resource_url.clone(),
                    format!("{:?}", e.kind),
                )
            })
            .collect();
        let systemic = summary
            .systemic_issues
            .iter()
            .map(|s| {
                let mut urls = s.affected_urls.clone();
                urls.sort();
                (
                    s.rule_id.as_str().to_owned(),
                    format!("{:?}", s.severity),
                    format!("{:?}", s.classification),
                    urls,
                )
            })
            .collect();

        let coverage = CrawlCoverage {
            fetched_urls: 0,
            reused_evidence_urls: 0,
            duplicate_offers: 0,
            ..summary.coverage
        };

        let (verdicts, acceptance) = canonical_verdicts(summary);

        Self {
            pages,
            findings,
            resources,
            edges,
            systemic,
            coverage,
            verdicts,
            acceptance,
        }
    }

    /// Human-readable differences from `other`, empty when both are equivalent.
    ///
    /// Meant for assertion messages: a failing comparison should say *what* diverged rather
    /// than print two large structures.
    #[must_use]
    pub fn differences(&self, other: &Self) -> Vec<String> {
        fn sets<T: Ord + std::fmt::Debug>(
            name: &str,
            left: &BTreeSet<T>,
            right: &BTreeSet<T>,
            out: &mut Vec<String>,
        ) {
            out.extend(
                left.difference(right)
                    .map(|x| format!("{name} only left: {x:?}")),
            );
            out.extend(
                right
                    .difference(left)
                    .map(|x| format!("{name} only right: {x:?}")),
            );
        }
        let mut out = Vec::new();
        sets("page", &self.pages, &other.pages, &mut out);
        sets("finding", &self.findings, &other.findings, &mut out);
        sets("resource", &self.resources, &other.resources, &mut out);
        sets("edge", &self.edges, &other.edges, &mut out);
        sets("systemic", &self.systemic, &other.systemic, &mut out);
        if self.coverage != other.coverage {
            out.push(format!(
                "coverage: {:?} vs {:?}",
                self.coverage, other.coverage
            ));
        }
        if self.verdicts != other.verdicts {
            out.push(format!(
                "verdicts: {:?} vs {:?}",
                self.verdicts, other.verdicts
            ));
        }
        if self.acceptance != other.acceptance {
            out.push(format!(
                "acceptance: {} vs {}",
                self.acceptance, other.acceptance
            ));
        }
        out
    }
}

/// Page and graph findings with sorted evidence locators.
fn canonical_findings(summary: &CrawlSummary) -> BTreeSet<CanonicalFinding> {
    let evidence = |refs: &[crate::domain::EvidenceRef]| {
        let mut out: Vec<String> = refs
            .iter()
            .map(|r| format!("{:?}: {}", r.source, r.detail))
            .collect();
        out.sort();
        out
    };
    let page_findings = summary.page_diagnostics.iter().flat_map(|d| {
        d.findings.iter().map(|f| CanonicalFinding {
            page: Some(d.url.clone()),
            rule_id: f.rule_id.as_str().to_owned(),
            fingerprint: f.fingerprint.0.clone(),
            severity: format!("{:?}", f.severity),
            evidence: evidence(&f.evidence_refs),
        })
    });
    let graph_findings = summary.graph_results.iter().flat_map(|a| {
        a.findings.iter().map(|f| CanonicalFinding {
            page: None,
            rule_id: f.rule_id.as_str().to_owned(),
            fingerprint: f.fingerprint.0.clone(),
            severity: format!("{:?}", f.severity),
            evidence: evidence(&f.evidence_refs),
        })
    });
    page_findings.chain(graph_findings).collect()
}

/// The overall and per-domain quality verdicts, and the default acceptance outcome.
fn canonical_verdicts(summary: &CrawlSummary) -> (Vec<String>, String) {
    let assessment = crate::analysis::assessment::assess_crawl_summary(summary);
    let mut verdicts = vec![format!("overall={:?}", assessment.overall_verdict)];
    verdicts.extend(
        assessment
            .domains
            .iter()
            .map(|d| format!("{:?}={:?}", d.domain, d.verdict)),
    );
    let acceptance = format!(
        "{:?}",
        crate::config::evaluate_crawl_policy_at(
            summary,
            &crate::config::PolicyConfig::default(),
            false,
            None,
            0,
        )
        .outcome
    );
    (verdicts, acceptance)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{DiscoveredPage, PageDiagnostics, PageFinding, PageType};
    use crate::domain::{
        AuditTarget, Confidence, FindingFingerprint, RuleId, Severity, TargetPolicy,
    };

    fn summary() -> CrawlSummary {
        let seed = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly)
            .expect("valid target");
        let rule_id = RuleId::new("sec.headers.csp");
        CrawlSummary {
            pages: vec![DiscoveredPage {
                url: seed.clone(),
                page_type: PageType::Unknown,
                depth: 0,
                status: PageCrawlStatus::Investigated,
            }],
            page_diagnostics: vec![PageDiagnostics {
                url: seed.as_str().to_owned(),
                http_status: Some(200),
                page_type: PageType::Unknown,
                status: PageCrawlStatus::Investigated,
                checks_passed: 0,
                checks_failed: 1,
                checks_skipped: 0,
                checks_unavailable: 0,
                findings: vec![PageFinding {
                    fingerprint: FindingFingerprint::compute(seed.as_str(), &rule_id, ""),
                    rule_id,
                    dwarf_id: crate::brigade::DwarfId::Sicherheits,
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    title: "Missing CSP".to_owned(),
                    summary: String::new(),
                    remediation: None,
                    evidence_refs: Vec::new(),
                }],
                external_links: Vec::new(),
            }],
            seed,
            systemic_issues: Vec::new(),
            budget_exhausted: false,
            graph_results: Vec::new(),
            coverage: CrawlCoverage {
                discovered_urls: 1,
                fetched_urls: 1,
                analysed_urls: 1,
                complete: true,
                ..CrawlCoverage::default()
            },
            resources: Vec::new(),
            page_resources: Vec::new(),
            analysis_totals: Vec::new(),
            page_validators: Vec::new(),
            recovery_errors: Vec::new(),
            browser_sampling: None,
        }
    }

    #[test]
    fn reused_evidence_is_equivalent_to_a_fresh_fetch() {
        let fresh = summary();
        let mut reused = summary();
        reused.pages[0].status = PageCrawlStatus::ReusedEvidence;
        reused.coverage.fetched_urls = 0;
        reused.coverage.reused_evidence_urls = 1;
        let diff = CanonicalCrawl::of(&fresh).differences(&CanonicalCrawl::of(&reused));
        assert!(diff.is_empty(), "{diff:?}");
    }

    #[test]
    fn a_changed_diagnosis_is_reported() {
        let base = CanonicalCrawl::of(&summary());

        let mut severity = summary();
        severity.page_diagnostics[0].findings[0].severity = Severity::High;
        assert_ne!(
            base.differences(&CanonicalCrawl::of(&severity)),
            Vec::<String>::new()
        );

        let mut identity = summary();
        identity.page_diagnostics[0].findings[0].fingerprint = FindingFingerprint::default();
        assert_ne!(
            base.differences(&CanonicalCrawl::of(&identity)),
            Vec::<String>::new()
        );

        let mut lost = summary();
        lost.page_diagnostics[0].findings.clear();
        let diff = base.differences(&CanonicalCrawl::of(&lost));
        assert!(
            diff.iter().any(|d| d.starts_with("finding only left")),
            "{diff:?}"
        );

        let mut coverage = summary();
        coverage.coverage.complete = false;
        assert_ne!(
            base.differences(&CanonicalCrawl::of(&coverage)),
            Vec::<String>::new()
        );
    }

    #[test]
    fn timing_findings_are_stripped_and_others_kept() {
        let mut with_timing = summary();
        let mut long_tasks = with_timing.page_diagnostics[0].findings[0].clone();
        long_tasks.rule_id = RuleId::new("perf.js.long_tasks");
        with_timing.page_diagnostics[0].findings.push(long_tasks);
        let stripped = without_timing_findings(&with_timing);
        let rules: Vec<&str> = stripped.page_diagnostics[0]
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert_eq!(rules, vec!["sec.headers.csp"]);
    }
}
