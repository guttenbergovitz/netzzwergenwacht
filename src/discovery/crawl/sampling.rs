//! Progressive diagnostic profiles, stratified browser sampling and session identity (ADR 0031).

use super::super::{
    CrawlBudget, CrawlSummary, DiscoveredPage, PageCrawlStatus, PageDiagnostics, PageType,
    cluster_systemic_issues,
};
use crate::analysis::{AuditLevel, AuditReport};
use crate::domain::{AuditTarget, CollectorOutcome, ExecutionBudget, Severity, TargetPolicy};
use crate::investigation::acquisition::FollowUpBudgetLimits;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::time::{Duration, Instant};
use url::Url;

/// Named ADR 0031 acquisition policy mapping depth tiers to explicit budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticProfile {
    /// Discovery and source-level checks only; no browser, bounded page count.
    Reconnaissance,
    /// Full deterministic page and resource inspection without browser sessions.
    Standard,
    /// Standard inspection plus a stratified browser sample.
    Deep,
    /// Deep evidence plus bounded agentic follow-up acquisition.
    Investigation,
    /// Repeated observation against retained history for change detection.
    Patrol,
}

/// Resolved execution policy for a [`DiagnosticProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileBudget {
    /// Bounded crawl limits for this profile.
    pub crawl_budget: CrawlBudget,
    /// Maximum pages selected for Level 2 browser sampling (`0` disables browser sampling).
    pub browser_sample_limit: usize,
    /// Whether agentic follow-up proposals may run under `followup_limits`.
    pub allow_agentic_followup: bool,
    /// Follow-up budget caps when `allow_agentic_followup` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub followup_limits: Option<FollowUpBudgetLimits>,
}

impl DiagnosticProfile {
    /// Maps a legacy CLI [`AuditLevel`] to its corresponding ADR 0031 profile.
    #[must_use]
    pub const fn from_audit_level(level: AuditLevel) -> Self {
        match level {
            AuditLevel::Quick => Self::Reconnaissance,
            AuditLevel::Surface => Self::Standard,
            AuditLevel::Full => Self::Deep,
        }
    }

    /// Returns the explicit crawl, browser-sample and follow-up budget policy for this profile.
    #[must_use]
    pub fn budget(self) -> ProfileBudget {
        match self {
            Self::Reconnaissance => {
                let (max_pages, max_depth) = AuditLevel::Quick.default_crawl_bounds();
                ProfileBudget {
                    crawl_budget: CrawlBudget {
                        max_pages,
                        max_depth,
                        max_duration: Duration::from_secs(30),
                    },
                    browser_sample_limit: 0,
                    allow_agentic_followup: false,
                    followup_limits: None,
                }
            }
            Self::Standard => {
                let (max_pages, max_depth) = AuditLevel::Surface.default_crawl_bounds();
                ProfileBudget {
                    crawl_budget: CrawlBudget {
                        max_pages,
                        max_depth,
                        max_duration: Duration::from_secs(90),
                    },
                    browser_sample_limit: 0,
                    allow_agentic_followup: false,
                    followup_limits: None,
                }
            }
            Self::Deep => {
                let (max_pages, max_depth) = AuditLevel::Full.default_crawl_bounds();
                ProfileBudget {
                    crawl_budget: CrawlBudget {
                        max_pages,
                        max_depth,
                        max_duration: Duration::from_secs(180),
                    },
                    browser_sample_limit: 6,
                    allow_agentic_followup: false,
                    followup_limits: None,
                }
            }
            Self::Investigation => {
                let (max_pages, max_depth) = AuditLevel::Surface.default_crawl_bounds();
                ProfileBudget {
                    crawl_budget: CrawlBudget {
                        max_pages,
                        max_depth,
                        max_duration: Duration::from_secs(120),
                    },
                    browser_sample_limit: 4,
                    allow_agentic_followup: true,
                    followup_limits: Some(FollowUpBudgetLimits::default()),
                }
            }
            Self::Patrol => ProfileBudget {
                crawl_budget: CrawlBudget {
                    max_pages: 25,
                    max_depth: 2,
                    max_duration: Duration::from_secs(90),
                },
                browser_sample_limit: 2,
                allow_agentic_followup: false,
                followup_limits: None,
            },
        }
    }
}

/// Origin of a page's selection into a browser sample (ADR 0031).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleOrigin {
    /// Selected by stratification across page type, locale and route family.
    Representative,
    /// Selected because prior deterministic evidence looked unusual or partial.
    AnomalyDriven,
}

/// Consent context under which a browser capture was collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentContext {
    /// Consent banner state was not established.
    #[default]
    Unknown,
    /// Default unconsented anonymous session.
    Anonymous,
    /// Consent rejected.
    Rejected,
    /// Consent accepted.
    Accepted,
}

/// Session identity bounding safe reuse of retained browser captures (ADR 0031).
///
/// Captures collected under different locales, consent states or authentication states
/// are incompatible and must never be reused for each other.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CaptureSessionIdentity {
    /// Normalised BCP-47 locale tag if known (e.g. `"en-gb"` or `"de"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// Consent context observed during capture.
    #[serde(default)]
    pub consent_context: ConsentContext,
    /// Whether the capture ran with an authenticated session.
    #[serde(default)]
    pub authenticated: bool,
}

impl CaptureSessionIdentity {
    /// Returns `true` only when `other` matches locale, consent context and auth state.
    #[must_use]
    pub fn is_compatible_with(&self, other: &Self) -> bool {
        self.locale.as_deref().map(str::to_ascii_lowercase)
            == other.locale.as_deref().map(str::to_ascii_lowercase)
            && self.consent_context == other.consent_context
            && self.authenticated == other.authenticated
    }
}

/// One page selected for browser inspection, carrying stratification and origin metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserSampleSelection {
    /// Selected page.
    pub page: DiscoveredPage,
    /// Detected URL locale segment, if any.
    pub locale: Option<String>,
    /// Coarse route family (first non-locale path segment, or `"/"`).
    pub route_family: String,
    /// Whether the page belongs to the representative or anomaly-driven sample.
    pub origin: SampleOrigin,
    /// Plain-language selection reason.
    pub reason: String,
}

/// Stratified selection plan splitting representative and anomaly-driven samples.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BrowserSamplePlan {
    /// Selected pages ordered representative-first, then anomaly-driven.
    pub selected: Vec<BrowserSampleSelection>,
    /// Eligible pages not included in `selected` due to the sample limit.
    pub not_selected: Vec<String>,
}

/// Persisted ADR 0031 accounting attached to [`CrawlSummary`] after browser sampling.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BrowserSamplingReport {
    /// URLs sampled under the stratified representative sample.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub representative_sampled: Vec<String>,
    /// URLs sampled because deterministic evidence flagged them as anomalous or partial.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomaly_sampled: Vec<String>,
    /// Eligible URLs that were not deeply inspected due to sample cap or deadline exhaustion.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_deeply_inspected: Vec<String>,
    /// Whether the browser sampling loop stopped early because `audit_timeout` ran out.
    #[serde(default)]
    pub budget_exhausted: bool,
    /// Session identity shared by the sampled captures (unauthenticated default today).
    #[serde(default)]
    pub session_identity: CaptureSessionIdentity,
}

impl BrowserSamplingReport {
    /// ADR 0031 guard: only a non-empty representative sample may justify application-wide rates.
    #[must_use]
    pub fn can_derive_application_rate(&self, origin: SampleOrigin) -> bool {
        matches!(origin, SampleOrigin::Representative) && !self.representative_sampled.is_empty()
    }
}

/// Extracts a BCP-47-style leading locale path segment (e.g. `en`, `de-de`, `pl`) if present.
#[must_use]
pub(super) fn extract_locale_tag(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    let first = parsed.path_segments()?.next()?;
    let bytes = first.as_bytes();
    let is_two_letter = bytes.len() == 2 && bytes.iter().all(u8::is_ascii_alphabetic);
    let is_region_tag = bytes.len() == 5
        && bytes[2] == b'-'
        && bytes[..2].iter().all(u8::is_ascii_alphabetic)
        && bytes[3..].iter().all(u8::is_ascii_alphabetic);
    if is_two_letter || is_region_tag {
        Some(first.to_ascii_lowercase())
    } else {
        None
    }
}

/// Extracts the route family (first non-locale path segment, or `"/"`).
#[must_use]
pub(super) fn extract_route_family(url: &str, locale: Option<&str>) -> String {
    let Ok(parsed) = Url::parse(url) else {
        return "/".to_owned();
    };
    let Some(segments) = parsed.path_segments() else {
        return "/".to_owned();
    };
    let skip = usize::from(locale.is_some());
    segments.filter(|s| !s.is_empty()).nth(skip).map_or_else(
        || "/".to_owned(),
        |seg| format!("/{}", seg.to_ascii_lowercase()),
    )
}

fn is_anomalous_page(page: &DiscoveredPage, diagnostics: &[PageDiagnostics]) -> bool {
    if page.status == PageCrawlStatus::PartiallyInvestigated {
        return true;
    }
    diagnostics
        .iter()
        .find(|d| d.url == page.url.as_str())
        .is_some_and(|d| {
            d.checks_failed > 0
                || d.findings
                    .iter()
                    .any(|f| matches!(f.severity, Severity::Critical | Severity::High))
        })
}

/// Builds a deterministic ADR 0031 sampling plan separating representative stratified pages
/// from anomaly-driven pages and recording every remaining eligible URL explicitly.
#[must_use]
pub fn select_browser_sample_plan(
    pages: &[DiscoveredPage],
    page_diagnostics: &[PageDiagnostics],
    limit: usize,
) -> BrowserSamplePlan {
    let eligible: Vec<&DiscoveredPage> = pages
        .iter()
        .filter(|p| {
            matches!(
                p.status,
                PageCrawlStatus::Investigated | PageCrawlStatus::PartiallyInvestigated
            )
        })
        .collect();
    if limit == 0 || eligible.is_empty() {
        return BrowserSamplePlan {
            selected: Vec::new(),
            not_selected: eligible.iter().map(|p| p.url.as_str().to_owned()).collect(),
        };
    }

    // Reserve at least one slot for the representative sample when limit >= 1 so a
    // single-page sample is never anomaly-only.
    let anomaly_cap = if limit >= 2 { (limit / 3).max(1) } else { 0 };
    let rep_cap = limit - anomaly_cap;

    let mut selected = Vec::with_capacity(limit.min(eligible.len()));
    let mut selected_urls: HashSet<&str> = HashSet::new();
    let mut seen_strata: BTreeSet<(PageType, Option<String>, String)> = BTreeSet::new();

    // Pass 1: representative stratification by (page_type, locale, route_family).
    for page in &eligible {
        if selected.len() >= rep_cap {
            break;
        }
        let locale = extract_locale_tag(page.url.as_str());
        let route_family = extract_route_family(page.url.as_str(), locale.as_deref());
        let stratum = (page.page_type, locale.clone(), route_family.clone());
        if seen_strata.insert(stratum) {
            selected_urls.insert(page.url.as_str());
            selected.push(BrowserSampleSelection {
                page: (*page).clone(),
                locale,
                route_family,
                origin: SampleOrigin::Representative,
                reason: "stratified by page type, locale and route family".to_owned(),
            });
        }
    }

    // Pass 2: anomaly-driven pages (distinct from the representative sample).
    let mut anomaly_count = 0usize;
    for page in &eligible {
        if anomaly_count >= anomaly_cap || selected.len() >= limit {
            break;
        }
        if !selected_urls.contains(page.url.as_str()) && is_anomalous_page(page, page_diagnostics) {
            let locale = extract_locale_tag(page.url.as_str());
            let route_family = extract_route_family(page.url.as_str(), locale.as_deref());
            selected_urls.insert(page.url.as_str());
            anomaly_count += 1;
            selected.push(BrowserSampleSelection {
                page: (*page).clone(),
                locale,
                route_family,
                origin: SampleOrigin::AnomalyDriven,
                reason: "prior deterministic evidence flagged failures or high severity".to_owned(),
            });
        }
    }

    // Pass 3: fill any unused slots from remaining eligible pages as representative.
    for page in &eligible {
        if selected.len() >= limit {
            break;
        }
        if selected_urls.insert(page.url.as_str()) {
            let locale = extract_locale_tag(page.url.as_str());
            let route_family = extract_route_family(page.url.as_str(), locale.as_deref());
            selected.push(BrowserSampleSelection {
                page: (*page).clone(),
                locale,
                route_family,
                origin: SampleOrigin::Representative,
                reason: "remaining representative sample slot".to_owned(),
            });
        }
    }

    let not_selected = eligible
        .into_iter()
        .filter(|p| !selected_urls.contains(p.url.as_str()))
        .map(|p| p.url.as_str().to_owned())
        .collect();

    BrowserSamplePlan {
        selected,
        not_selected,
    }
}

/// Runs headless browser collection on up to `sample_limit` investigated pages
/// from `summary`, separating representative stratified sampling from anomaly-driven
/// selection and explicitly recording every un-sampled or deadline-skipped page (ADR 0031).
pub async fn sample_browser_on_crawl(
    summary: &mut CrawlSummary,
    sample_limit: usize,
    exec_budget: ExecutionBudget,
    policy: TargetPolicy,
) {
    if sample_limit == 0 {
        return;
    }

    let plan = select_browser_sample_plan(&summary.pages, &summary.page_diagnostics, sample_limit);
    let started = Instant::now();
    let mut browser_reports: Vec<(AuditTarget, PageType, AuditReport)> = Vec::new();
    let mut sampling_report = BrowserSamplingReport {
        representative_sampled: Vec::new(),
        anomaly_sampled: Vec::new(),
        not_deeply_inspected: plan.not_selected,
        budget_exhausted: false,
        session_identity: CaptureSessionIdentity {
            locale: None,
            consent_context: ConsentContext::Anonymous,
            authenticated: false,
        },
    };

    for (idx, item) in plan.selected.iter().enumerate() {
        let remaining = exec_budget.audit_timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            sampling_report.budget_exhausted = true;
            for skipped in &plan.selected[idx..] {
                sampling_report
                    .not_deeply_inspected
                    .push(skipped.page.url.as_str().to_owned());
            }
            break;
        }
        let page = &item.page;
        let outcome = crate::adapters::browser::run_browser_with_policy(
            &page.url,
            remaining.min(std::time::Duration::from_secs(25)),
            policy,
        )
        .await;
        match item.origin {
            SampleOrigin::Representative => sampling_report
                .representative_sampled
                .push(page.url.as_str().to_owned()),
            SampleOrigin::AnomalyDriven => sampling_report
                .anomaly_sampled
                .push(page.url.as_str().to_owned()),
        }
        let snapshot = crate::domain::EvidenceSnapshot {
            target: page.url.clone(),
            captured_at_unix_secs: 0,
            http: CollectorOutcome::Skipped {
                reason: "already acquired during crawl".to_owned(),
            },
            tls: CollectorOutcome::Skipped {
                reason: "not collected in browser sample pass".to_owned(),
            },
            browser: outcome,
            lighthouse: CollectorOutcome::Skipped {
                reason: "not collected in browser sample pass".to_owned(),
            },
            axe: CollectorOutcome::Skipped {
                reason: "not collected in browser sample pass".to_owned(),
            },
            external_links: CollectorOutcome::default(),
            user_agent_comparisons: CollectorOutcome::default(),
        };
        let browser_res = crate::analysis::browser::analyse(&snapshot);
        let func_res = crate::analysis::journeys::analyse_functional_behaviour(&snapshot);
        let mut merged = merge_browser_analyser_results(&page.url, browser_res, func_res);
        // Browser-sampled findings did not pass through `analysis::run_all`, so they still
        // need their page-scoped identity before they reach the acceptance gate.
        crate::analysis::populate_fingerprints(
            page.url.as_str(),
            std::slice::from_mut(&mut merged),
        );
        merge_into_crawl_summary(summary, &page.url, &merged);
        browser_reports.push((
            page.url.clone(),
            page.page_type,
            AuditReport {
                schema_version: crate::analysis::REPORT_SCHEMA_VERSION.to_owned(),
                target: page.url.clone(),
                captured_at_unix_secs: 0,
                http: snapshot.http,
                level2_collectors: Vec::new(),
                analysers: vec![merged],
                summary: crate::analysis::AuditSummary::default(),
                rendered_history: None,
                ai_synthesis: None,
                store_error: None,
                cancelled: false,
            },
        ));
    }

    sampling_report.not_deeply_inspected.sort();
    sampling_report.not_deeply_inspected.dedup();
    summary.browser_sampling = Some(sampling_report);

    if browser_reports.len() >= 2 {
        summary
            .systemic_issues
            .extend(cluster_systemic_issues(&browser_reports));
    }
}

pub(super) fn merge_browser_analyser_results(
    _url: &AuditTarget,
    mut a: crate::domain::AnalyserResult,
    b: crate::domain::AnalyserResult,
) -> crate::domain::AnalyserResult {
    a.findings.extend(b.findings);
    a.checks.extend(b.checks);
    a
}

pub(super) fn merge_into_crawl_summary(
    summary: &mut CrawlSummary,
    url: &AuditTarget,
    res: &crate::domain::AnalyserResult,
) {
    let (mut passed, mut failed, mut skipped, mut unavailable) = (0usize, 0usize, 0usize, 0usize);
    for check in &res.checks {
        match check {
            crate::domain::CheckStatus::Passed { .. } => passed += 1,
            crate::domain::CheckStatus::Failed { .. } => failed += 1,
            crate::domain::CheckStatus::Skipped { .. } => skipped += 1,
            crate::domain::CheckStatus::Unavailable { .. } => unavailable += 1,
        }
    }
    if let Some(diag) = summary
        .page_diagnostics
        .iter_mut()
        .find(|d| d.url == url.as_str())
    {
        diag.checks_passed = diag.checks_passed.saturating_add(passed);
        diag.checks_failed = diag.checks_failed.saturating_add(failed);
        diag.checks_skipped = diag.checks_skipped.saturating_add(skipped);
        diag.checks_unavailable = diag.checks_unavailable.saturating_add(unavailable);
        for f in &res.findings {
            diag.findings.push(super::super::PageFinding {
                rule_id: f.rule_id.clone(),
                dwarf_id: res.dwarf_id,
                severity: f.severity,
                confidence: f.confidence,
                title: f.title.clone(),
                summary: f.summary.clone(),
                remediation: f.remediation.clone(),
                evidence_refs: f.evidence_refs.clone(),
                fingerprint: f.fingerprint.clone(),
            });
        }
    }
    if let Some(total) = summary
        .analysis_totals
        .iter_mut()
        .find(|t| t.dwarf_id == res.dwarf_id)
    {
        total.checks_evaluated = total.checks_evaluated.saturating_add(passed + failed);
        total.checks_passed = total.checks_passed.saturating_add(passed);
        total.checks_failed = total.checks_failed.saturating_add(failed);
        total.checks_skipped = total.checks_skipped.saturating_add(skipped);
        total.checks_unavailable = total.checks_unavailable.saturating_add(unavailable);
        total.findings_count = total.findings_count.saturating_add(res.findings.len());
    } else {
        summary
            .analysis_totals
            .push(super::super::DwarfAnalysisTotal {
                dwarf_id: res.dwarf_id,
                checks_evaluated: passed + failed,
                checks_passed: passed,
                checks_failed: failed,
                checks_skipped: skipped,
                checks_unavailable: unavailable,
                findings_count: res.findings.len(),
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(url: &str, page_type: PageType, status: PageCrawlStatus) -> DiscoveredPage {
        DiscoveredPage {
            url: AuditTarget::parse(url, TargetPolicy::PublicOnly).unwrap(),
            page_type,
            depth: 1,
            status,
        }
    }

    #[test]
    fn diagnostic_profiles_map_cleanly_onto_explicit_budgets() {
        let recon = DiagnosticProfile::from_audit_level(AuditLevel::Quick).budget();
        assert_eq!(recon.browser_sample_limit, 0);
        assert!(!recon.allow_agentic_followup);

        let deep = DiagnosticProfile::Deep.budget();
        assert!(deep.browser_sample_limit > 0);
        assert!(!deep.allow_agentic_followup);

        let inv = DiagnosticProfile::Investigation.budget();
        assert!(inv.allow_agentic_followup);
        assert!(inv.followup_limits.is_some());
    }

    #[test]
    fn stratifies_by_locale_and_route_family_and_separates_anomalies() {
        let pages = vec![
            page(
                "https://example.org/en/products/1",
                PageType::Article,
                PageCrawlStatus::Investigated,
            ),
            page(
                "https://example.org/en/products/2",
                PageType::Article,
                PageCrawlStatus::Investigated,
            ),
            page(
                "https://example.org/de/pricing",
                PageType::Article,
                PageCrawlStatus::Investigated,
            ),
            page(
                "https://example.org/en/blog/post",
                PageType::Article,
                PageCrawlStatus::PartiallyInvestigated,
            ),
            page(
                "https://example.org/fr/docs/intro",
                PageType::Article,
                PageCrawlStatus::Investigated,
            ),
        ];
        let plan = select_browser_sample_plan(&pages, &[], 3);
        assert_eq!(plan.selected.len(), 3);
        assert!(
            plan.selected
                .iter()
                .any(|s| s.origin == SampleOrigin::Representative
                    && s.locale.as_deref() == Some("en"))
        );
        assert!(
            plan.selected
                .iter()
                .any(|s| s.origin == SampleOrigin::Representative
                    && s.locale.as_deref() == Some("de"))
        );
        assert!(
            plan.selected
                .iter()
                .any(|s| s.origin == SampleOrigin::AnomalyDriven
                    && s.page.url.as_str().contains("/blog/post"))
        );
        assert_eq!(plan.not_selected.len(), 2);
        assert!(plan.not_selected.iter().any(|u| u.contains("/products/2")));
        assert!(
            plan.not_selected
                .iter()
                .any(|u| u.contains("/fr/docs/intro"))
        );
    }

    #[test]
    fn session_identity_refuses_incompatible_locale_consent_or_auth() {
        let base = CaptureSessionIdentity {
            locale: Some("en-GB".to_owned()),
            consent_context: ConsentContext::Anonymous,
            authenticated: false,
        };
        assert!(base.is_compatible_with(&CaptureSessionIdentity {
            locale: Some("en-gb".to_owned()),
            consent_context: ConsentContext::Anonymous,
            authenticated: false,
        }));
        assert!(!base.is_compatible_with(&CaptureSessionIdentity {
            locale: Some("de-de".to_owned()),
            ..base.clone()
        }));
        assert!(!base.is_compatible_with(&CaptureSessionIdentity {
            consent_context: ConsentContext::Accepted,
            ..base.clone()
        }));
        assert!(!base.is_compatible_with(&CaptureSessionIdentity {
            authenticated: true,
            ..base.clone()
        }));
    }

    #[test]
    fn anomaly_only_sample_cannot_derive_application_wide_rate() {
        let report = BrowserSamplingReport {
            representative_sampled: Vec::new(),
            anomaly_sampled: vec!["https://example.org/broken".to_owned()],
            not_deeply_inspected: Vec::new(),
            budget_exhausted: false,
            session_identity: CaptureSessionIdentity::default(),
        };
        assert!(!report.can_derive_application_rate(SampleOrigin::AnomalyDriven));
        assert!(!report.can_derive_application_rate(SampleOrigin::Representative));
    }

    #[tokio::test]
    async fn browser_sampling_records_uninspected_remainder_when_budget_is_zero() {
        let mut summary = CrawlSummary {
            seed: AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap(),
            pages: vec![
                page(
                    "https://example.org/a",
                    PageType::Article,
                    PageCrawlStatus::Investigated,
                ),
                page(
                    "https://example.org/b",
                    PageType::Article,
                    PageCrawlStatus::Investigated,
                ),
            ],
            systemic_issues: Vec::new(),
            budget_exhausted: false,
            graph_results: Vec::new(),
            coverage: super::super::super::CrawlCoverage::default(),
            resources: Vec::new(),
            page_resources: Vec::new(),
            analysis_totals: Vec::new(),
            page_diagnostics: Vec::new(),
            page_validators: Vec::new(),
            recovery_errors: Vec::new(),
            browser_sampling: None,
        };
        sample_browser_on_crawl(
            &mut summary,
            1,
            ExecutionBudget {
                audit_timeout: Duration::ZERO,
                ..ExecutionBudget::default()
            },
            TargetPolicy::PublicOnly,
        )
        .await;
        let report = summary.browser_sampling.expect("sampling report recorded");
        assert!(report.budget_exhausted);
        assert_eq!(report.not_deeply_inspected.len(), 2);
    }
}
