//! Multi-dimensional quality assessment model (Phase II §8).
//!
//! Quality is never collapsed into an arbitrary `0–100` score. Instead, each
//! quality domain receives an explicit [`DomainVerdict`] (`Pass`, `Fail`,
//! `InsufficientEvidence`, `NotApplicable`, or `Waived`) grounded in observed
//! collector outcomes, check statuses, and deterministic findings.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::analysis::AuditReport;
use crate::brigade::DwarfId;
use crate::domain::{
    AnalyserResult, CheckStatus, CollectorOutcome, Confidence, Measurement, MeasurementUnit,
    Severity,
};

/// Quality dimensions evaluated by `NetzZwergenWacht` (Phase II §8).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum QualityDomain {
    /// Functional behaviour and user-facing interaction integrity.
    FunctionalIntegrity,
    /// Browser runtime stability, console/exception health, and resource loading.
    RuntimeStability,
    /// Laboratory and runtime performance characteristics.
    Performance,
    /// Automated accessibility checks (never proof of legal WCAG compliance).
    Accessibility,
    /// Layout geometry, responsive behaviour, and visual integrity.
    VisualQuality,
    /// External surface security, TLS, headers, cookies, and CSP.
    SurfaceSecurity,
    /// Consent behaviour, third-party tracking, and browser storage hygiene.
    Privacy,
    /// Content quality, localisation, media integrity, and link health.
    ContentIntegrity,
    /// Indexability, metadata, structured data, and semantic discoverability.
    Discoverability,
    /// Network availability, transport reliability, and dependency resilience.
    Reliability,
    /// Completeness and integrity of collected diagnostic evidence.
    EvidenceCoverage,
}

impl QualityDomain {
    /// All eleven Phase II quality domains in canonical display order.
    pub const ALL: [Self; 11] = [
        Self::FunctionalIntegrity,
        Self::RuntimeStability,
        Self::Performance,
        Self::Accessibility,
        Self::VisualQuality,
        Self::SurfaceSecurity,
        Self::Privacy,
        Self::ContentIntegrity,
        Self::Discoverability,
        Self::Reliability,
        Self::EvidenceCoverage,
    ];

    /// Concise human-readable label for reports and TUI panels.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::FunctionalIntegrity => "Functional Integrity",
            Self::RuntimeStability => "Runtime Stability",
            Self::Performance => "Performance",
            Self::Accessibility => "Accessibility",
            Self::VisualQuality => "Visual Quality",
            Self::SurfaceSecurity => "Surface Security",
            Self::Privacy => "Privacy",
            Self::ContentIntegrity => "Content Integrity",
            Self::Discoverability => "Discoverability",
            Self::Reliability => "Reliability",
            Self::EvidenceCoverage => "Evidence Coverage",
        }
    }
}

/// Explicit verdict for a single [`QualityDomain`] or overall assessment.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DomainVerdict {
    /// No blocking defects observed and required evidence was captured.
    Pass,
    /// One or more blocking defects (`Critical` or `High`) were observed.
    Fail,
    /// Required evidence was missing, failed, skipped, or inconclusive.
    InsufficientEvidence,
    /// Domain is not applicable to the target or configured profile.
    NotApplicable,
    /// Observed defects were explicitly waived under a documented exception.
    Waived,
}

impl DomainVerdict {
    /// Short uppercase badge suitable for tables and terminal summaries.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::InsufficientEvidence => "INSUFF",
            Self::NotApplicable => "N/A",
            Self::Waived => "WAIVED",
        }
    }
}

/// Assessment result for a single [`QualityDomain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DomainAssessment {
    /// Evaluated quality domain.
    pub domain: QualityDomain,
    /// Explicit verdict for this domain.
    pub verdict: DomainVerdict,
    /// Count of `Critical` or `High` findings in this domain.
    pub critical_high_count: usize,
    /// Count of `Medium` findings in this domain.
    pub medium_count: usize,
    /// Count of `Low` or `Info` findings in this domain.
    pub low_info_count: usize,
    /// Number of checks skipped or unavailable in this domain.
    pub checks_unavailable: usize,
    /// Evidence-grounded explanation of the verdict.
    pub rationale: String,
}

/// Causal scope classification of a prioritised remediation item.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DefectScope {
    /// Verified shared root cause (for example shared failing asset or site-wide dependency).
    ConfirmedSharedCause,
    /// Suspected shared template or pattern across multiple pages.
    SuspectedCommonCause,
    /// Same rule recurring across 2+ pages without a single confirmed common cause.
    RecurringDefect,
    /// Isolated single-page or individual finding.
    IndividualDefect,
}

/// Deterministic "Fix first" remediation recommendation ranked by severity,
/// confidence, affected-page leverage, and release-blocker status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RemediationPriorityItem {
    /// 1-based priority rank (`1` = highest leverage fix).
    pub rank: usize,
    /// Rule identifier or systemic cluster identifier.
    pub rule_id: String,
    /// Human-readable title describing what is wrong.
    pub title: String,
    /// Causal scope classification.
    pub scope: DefectScope,
    /// Highest observed severity.
    pub severity: Severity,
    /// Evidence confidence.
    pub confidence: Confidence,
    /// Whether this item is a release blocker (`Critical` or `High`).
    pub release_blocker: bool,
    /// Number of affected pages (`1` minimum for site-level items).
    pub affected_pages: usize,
    /// Percentage of analysed pages affected (`0..=100`).
    pub affected_page_pct: u8,
    /// Concrete guidance on how to verify the fix.
    pub verification_hint: String,
    /// Bounded sample of affected URLs or evidence references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_locations: Vec<String>,
    /// Deterministic priority score used for ordering.
    pub priority_score: u32,
}

/// Multi-dimensional quality assessment across all Phase II domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QualityAssessment {
    /// Per-domain verdicts and counts.
    pub domains: Vec<DomainAssessment>,
    /// Aggregate verdict that never hides `Fail` or `InsufficientEvidence`.
    pub overall_verdict: DomainVerdict,
    /// Blocking issues (`Critical`/`High` findings or failed required gates).
    pub blockers: Vec<String>,
    /// Explicit scope and evidence limitations.
    pub limitations: Vec<String>,
    /// Top deterministic "Fix first" remediation items ranked by leverage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fix_first: Vec<RemediationPriorityItem>,
}

/// Maps an analyser specialist and optional rule prefix to a [`QualityDomain`].
#[must_use]
pub fn domain_for_rule(dwarf_id: DwarfId, rule_id: &str) -> QualityDomain {
    if rule_id.starts_with("sec.privacy") {
        return QualityDomain::Privacy;
    }
    if rule_id.starts_with("browser.interaction") || rule_id.starts_with("func.") {
        return QualityDomain::FunctionalIntegrity;
    }
    match dwarf_id {
        DwarfId::Netz => QualityDomain::Reliability,
        DwarfId::Sicherheits => QualityDomain::SurfaceSecurity,
        DwarfId::Leistungs => QualityDomain::Performance,
        DwarfId::Struktur | DwarfId::Such => QualityDomain::Discoverability,
        DwarfId::Zugaenglichkeits => QualityDomain::Accessibility,
        DwarfId::Inhalts => QualityDomain::ContentIntegrity,
        DwarfId::Gestaltungs => QualityDomain::VisualQuality,
        DwarfId::Browser => QualityDomain::RuntimeStability,
        DwarfId::Dokumentations | DwarfId::Kommandant => QualityDomain::EvidenceCoverage,
    }
}

#[derive(Default)]
struct DomainAccumulator {
    critical_high: usize,
    medium: usize,
    low_info: usize,
    passed_checks: usize,
    skipped_or_unavailable: usize,
}

/// Computes a multi-dimensional [`QualityAssessment`] from an [`AuditReport`].
#[must_use]
pub fn assess_audit_report(report: &AuditReport) -> QualityAssessment {
    let http_complete = matches!(report.http, CollectorOutcome::Captured { .. });
    let mut limitations = Vec::new();
    if !http_complete {
        limitations.push(format!(
            "Primary HTTP collection did not complete cleanly ({:?}).",
            collector_state_label(&report.http)
        ));
    }
    for l2 in &report.level2_collectors {
        if l2.state != crate::domain::CollectorState::Captured {
            let detail = l2.detail.as_deref().unwrap_or("not captured");
            limitations.push(format!(
                "Collector `{}` is {} ({detail}).",
                l2.collector, l2.state
            ));
        }
    }

    assess_from_analysers(&report.analysers, http_complete, limitations)
}

/// Computes a multi-dimensional [`QualityAssessment`] from an application-wide
/// [`crate::discovery::CrawlSummary`].
#[must_use]
pub fn assess_crawl_summary(summary: &crate::discovery::CrawlSummary) -> QualityAssessment {
    let mut limitations = Vec::new();
    if !summary.coverage.complete {
        limitations.push(format!(
            "Bounded crawl covered {}/{} discovered URL(s).",
            summary.coverage.analysed_urls, summary.coverage.discovered_urls
        ));
    }
    if summary.budget_exhausted {
        limitations.push("Crawl terminated early due to execution budget.".to_owned());
    }

    let mut accs = [
        (
            QualityDomain::FunctionalIntegrity,
            DomainAccumulator::default(),
        ),
        (
            QualityDomain::RuntimeStability,
            DomainAccumulator::default(),
        ),
        (QualityDomain::Performance, DomainAccumulator::default()),
        (QualityDomain::Accessibility, DomainAccumulator::default()),
        (QualityDomain::VisualQuality, DomainAccumulator::default()),
        (QualityDomain::SurfaceSecurity, DomainAccumulator::default()),
        (QualityDomain::Privacy, DomainAccumulator::default()),
        (
            QualityDomain::ContentIntegrity,
            DomainAccumulator::default(),
        ),
        (QualityDomain::Discoverability, DomainAccumulator::default()),
        (QualityDomain::Reliability, DomainAccumulator::default()),
        (
            QualityDomain::EvidenceCoverage,
            DomainAccumulator::default(),
        ),
    ];

    for total in &summary.analysis_totals {
        let domain = domain_for_rule(total.dwarf_id, "");
        if let Some((_, acc)) = accs.iter_mut().find(|(d, _)| *d == domain) {
            acc.passed_checks = acc.passed_checks.saturating_add(total.checks_passed);
            acc.skipped_or_unavailable = acc
                .skipped_or_unavailable
                .saturating_add(total.checks_skipped + total.checks_unavailable);
        }
    }
    for page in &summary.page_diagnostics {
        for f in &page.findings {
            let domain = domain_for_rule(f.dwarf_id, f.rule_id.as_str());
            if let Some((_, acc)) = accs.iter_mut().find(|(d, _)| *d == domain) {
                match f.severity {
                    Severity::Critical | Severity::High => {
                        acc.critical_high = acc.critical_high.saturating_add(1);
                    }
                    Severity::Medium => acc.medium = acc.medium.saturating_add(1),
                    Severity::Low | Severity::Info => {
                        acc.low_info = acc.low_info.saturating_add(1);
                    }
                }
            }
        }
    }
    for analyser in &summary.graph_results {
        for f in &analyser.findings {
            let domain = domain_for_rule(analyser.dwarf_id, f.rule_id.as_str());
            if let Some((_, acc)) = accs.iter_mut().find(|(d, _)| *d == domain) {
                match f.severity {
                    Severity::Critical | Severity::High => {
                        acc.critical_high = acc.critical_high.saturating_add(1);
                    }
                    Severity::Medium => acc.medium = acc.medium.saturating_add(1),
                    Severity::Low | Severity::Info => {
                        acc.low_info = acc.low_info.saturating_add(1);
                    }
                }
            }
        }
    }

    let http_complete = summary.coverage.analysed_urls > 0 && !summary.budget_exhausted;
    let mut assessment = finalise_assessment(accs, http_complete, limitations);
    assessment.fix_first = prioritise_crawl_remediations(summary);
    assessment
}

/// Computes a multi-dimensional [`QualityAssessment`] from raw analyser results
/// and HTTP completeness.
#[must_use]
pub fn assess_from_analysers(
    analysers: &[AnalyserResult],
    http_complete: bool,
    limitations: Vec<String>,
) -> QualityAssessment {
    let accs = accumulate_domains(analysers);
    let mut assessment = finalise_assessment(accs, http_complete, limitations);
    assessment.fix_first = prioritise_analyser_remediations(analysers);
    assessment
}

const MAX_FIX_FIRST_ITEMS: usize = 15;

fn compute_priority_score(
    severity: Severity,
    confidence: Confidence,
    scope: DefectScope,
    affected_pages: usize,
    affected_page_pct: u8,
) -> u32 {
    let sev_w = match severity {
        Severity::Critical => 400,
        Severity::High => 300,
        Severity::Medium => 200,
        Severity::Low => 100,
        Severity::Info => 20,
    };
    let conf_w = match confidence {
        Confidence::High => 40,
        Confidence::Medium => 20,
        Confidence::Low => 5,
    };
    let scope_w = match scope {
        DefectScope::ConfirmedSharedCause => 60,
        DefectScope::SuspectedCommonCause => 40,
        DefectScope::RecurringDefect => 25,
        DefectScope::IndividualDefect => 0,
    };
    let pages_w = u32::try_from(affected_pages.saturating_mul(5).min(100)).unwrap_or(100);
    sev_w + conf_w + scope_w + pages_w + u32::from(affected_page_pct)
}

fn pct_of(part: usize, total: usize) -> u8 {
    if total == 0 {
        return 0;
    }
    let pct = part.saturating_mul(100) / total;
    u8::try_from(pct.min(100)).unwrap_or(100)
}

fn prioritise_crawl_remediations(
    summary: &crate::discovery::CrawlSummary,
) -> Vec<RemediationPriorityItem> {
    let total_pages = summary.coverage.analysed_urls.max(1);
    let mut items = Vec::new();
    let mut systemic_rules = std::collections::BTreeSet::new();

    for issue in &summary.systemic_issues {
        systemic_rules.insert(issue.rule_id.to_string());
        let affected_pages = issue.affected_urls.len().max(1);
        let pct = pct_of(affected_pages, total_pages);
        let scope = if issue.rule_id.as_str().starts_with("netz.dependency.") {
            DefectScope::ConfirmedSharedCause
        } else if matches!(
            issue.classification,
            crate::discovery::SystemicClassification::SuspectedSharedTemplate
                | crate::discovery::SystemicClassification::SuspectedCommonConfiguration
        ) {
            DefectScope::SuspectedCommonCause
        } else {
            DefectScope::RecurringDefect
        };
        items.push(RemediationPriorityItem {
            rank: 0,
            rule_id: issue.rule_id.to_string(),
            title: issue.summary.clone(),
            scope,
            severity: issue.severity,
            confidence: Confidence::High,
            release_blocker: matches!(issue.severity, Severity::Critical | Severity::High),
            affected_pages,
            affected_page_pct: pct,
            verification_hint: format!(
                "Re-run `nzw scan {}` and confirm `{}` drops to 0 affected URLs.",
                summary.seed.as_str(),
                issue.rule_id.as_str()
            ),
            sample_locations: issue.affected_urls.iter().take(5).cloned().collect(),
            priority_score: compute_priority_score(
                issue.severity,
                Confidence::High,
                scope,
                affected_pages,
                pct,
            ),
        });
    }

    for analyser in &summary.graph_results {
        for f in &analyser.findings {
            let pct = pct_of(1, total_pages);
            items.push(RemediationPriorityItem {
                rank: 0,
                rule_id: f.rule_id.to_string(),
                title: f.title.clone(),
                scope: DefectScope::ConfirmedSharedCause,
                severity: f.severity,
                confidence: f.confidence,
                release_blocker: matches!(f.severity, Severity::Critical | Severity::High),
                affected_pages: 1,
                affected_page_pct: pct,
                verification_hint: f.remediation.clone().unwrap_or_else(|| {
                    format!("Re-run scan and verify `{}` passes.", f.rule_id.as_str())
                }),
                sample_locations: f
                    .evidence_refs
                    .iter()
                    .take(3)
                    .map(|e| e.detail.clone())
                    .collect(),
                priority_score: compute_priority_score(
                    f.severity,
                    f.confidence,
                    DefectScope::ConfirmedSharedCause,
                    1,
                    pct,
                ),
            });
        }
    }

    push_page_diagnostic_remediations(
        &summary.page_diagnostics,
        &systemic_rules,
        total_pages,
        &mut items,
    );

    finalise_fix_first(items)
}

struct RuleAggregate {
    severity: Severity,
    confidence: Confidence,
    title: String,
    remediation: Option<String>,
    urls: Vec<String>,
}

fn push_page_diagnostic_remediations(
    page_diagnostics: &[crate::discovery::PageDiagnostics],
    systemic_rules: &std::collections::BTreeSet<String>,
    total_pages: usize,
    items: &mut Vec<RemediationPriorityItem>,
) {
    let mut by_rule: std::collections::BTreeMap<String, RuleAggregate> =
        std::collections::BTreeMap::new();
    for diag in page_diagnostics {
        for f in &diag.findings {
            if systemic_rules.contains(f.rule_id.as_str()) {
                continue;
            }
            let entry = by_rule
                .entry(f.rule_id.to_string())
                .or_insert_with(|| RuleAggregate {
                    severity: f.severity,
                    confidence: f.confidence,
                    title: f.title.clone(),
                    remediation: f.remediation.clone(),
                    urls: Vec::new(),
                });
            if f.severity > entry.severity {
                entry.severity = f.severity;
            }
            if !entry.urls.contains(&diag.url) {
                entry.urls.push(diag.url.clone());
            }
        }
    }

    for (rule_id, agg) in by_rule {
        let affected_pages = agg.urls.len().max(1);
        let pct = pct_of(affected_pages, total_pages);
        let scope = if affected_pages >= 2 {
            DefectScope::RecurringDefect
        } else {
            DefectScope::IndividualDefect
        };
        items.push(RemediationPriorityItem {
            rank: 0,
            rule_id: rule_id.clone(),
            title: agg.title,
            scope,
            severity: agg.severity,
            confidence: agg.confidence,
            release_blocker: matches!(agg.severity, Severity::Critical | Severity::High),
            affected_pages,
            affected_page_pct: pct,
            verification_hint: agg.remediation.unwrap_or_else(|| {
                format!("Re-run `nzw scan` and confirm `{rule_id}` is resolved.")
            }),
            sample_locations: agg.urls.into_iter().take(5).collect(),
            priority_score: compute_priority_score(
                agg.severity,
                agg.confidence,
                scope,
                affected_pages,
                pct,
            ),
        });
    }
}

fn prioritise_analyser_remediations(analysers: &[AnalyserResult]) -> Vec<RemediationPriorityItem> {
    let mut items = Vec::new();
    for analyser in analysers {
        for f in &analyser.findings {
            items.push(RemediationPriorityItem {
                rank: 0,
                rule_id: f.rule_id.to_string(),
                title: f.title.clone(),
                scope: DefectScope::IndividualDefect,
                severity: f.severity,
                confidence: f.confidence,
                release_blocker: matches!(f.severity, Severity::Critical | Severity::High),
                affected_pages: 1,
                affected_page_pct: 100,
                verification_hint: f.remediation.clone().unwrap_or_else(|| {
                    format!(
                        "Re-run `nzw check` and confirm `{}` passes.",
                        f.rule_id.as_str()
                    )
                }),
                sample_locations: f
                    .evidence_refs
                    .iter()
                    .take(3)
                    .map(|e| e.detail.clone())
                    .collect(),
                priority_score: compute_priority_score(
                    f.severity,
                    f.confidence,
                    DefectScope::IndividualDefect,
                    1,
                    100,
                ),
            });
        }
    }
    finalise_fix_first(items)
}

fn finalise_fix_first(mut items: Vec<RemediationPriorityItem>) -> Vec<RemediationPriorityItem> {
    items.sort_by(|a, b| {
        b.priority_score
            .cmp(&a.priority_score)
            .then_with(|| b.affected_pages.cmp(&a.affected_pages))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    items.truncate(MAX_FIX_FIRST_ITEMS);
    for (idx, item) in items.iter_mut().enumerate() {
        item.rank = idx + 1;
    }
    items
}

fn finalise_assessment(
    accs: [(QualityDomain, DomainAccumulator); 11],
    http_complete: bool,
    mut limitations: Vec<String>,
) -> QualityAssessment {
    let mut domains = Vec::with_capacity(accs.len());
    let mut blockers = Vec::new();
    let mut any_fail = false;
    let mut any_insufficient = !http_complete;

    for (domain, acc) in accs {
        let assessment = build_domain_assessment(domain, &acc, http_complete);
        match assessment.verdict {
            DomainVerdict::Fail => {
                any_fail = true;
                blockers.push(format!(
                    "{}: {} critical/high finding(s)",
                    domain.label(),
                    acc.critical_high
                ));
            }
            DomainVerdict::InsufficientEvidence => any_insufficient = true,
            DomainVerdict::Pass | DomainVerdict::NotApplicable | DomainVerdict::Waived => {}
        }
        domains.push(assessment);
    }

    if limitations.is_empty() && any_insufficient {
        limitations.push(
            "One or more quality domains lack complete evidence (uncollected or skipped checks)."
                .to_owned(),
        );
    }

    let overall_verdict = if any_fail {
        DomainVerdict::Fail
    } else if any_insufficient {
        DomainVerdict::InsufficientEvidence
    } else {
        DomainVerdict::Pass
    };

    QualityAssessment {
        domains,
        overall_verdict,
        blockers,
        limitations,
        fix_first: Vec::new(),
    }
}

fn accumulate_domains(analysers: &[AnalyserResult]) -> [(QualityDomain, DomainAccumulator); 11] {
    let mut accs = [
        (
            QualityDomain::FunctionalIntegrity,
            DomainAccumulator::default(),
        ),
        (
            QualityDomain::RuntimeStability,
            DomainAccumulator::default(),
        ),
        (QualityDomain::Performance, DomainAccumulator::default()),
        (QualityDomain::Accessibility, DomainAccumulator::default()),
        (QualityDomain::VisualQuality, DomainAccumulator::default()),
        (QualityDomain::SurfaceSecurity, DomainAccumulator::default()),
        (QualityDomain::Privacy, DomainAccumulator::default()),
        (
            QualityDomain::ContentIntegrity,
            DomainAccumulator::default(),
        ),
        (QualityDomain::Discoverability, DomainAccumulator::default()),
        (QualityDomain::Reliability, DomainAccumulator::default()),
        (
            QualityDomain::EvidenceCoverage,
            DomainAccumulator::default(),
        ),
    ];

    for analyser in analysers {
        for check in &analyser.checks {
            let (rule_id, is_passed, is_unavailable) = match check {
                CheckStatus::Passed { rule_id, .. } => (rule_id, true, false),
                CheckStatus::Failed { rule_id, .. } => (rule_id, false, false),
                CheckStatus::Skipped { rule_id, .. } | CheckStatus::Unavailable { rule_id, .. } => {
                    (rule_id, false, true)
                }
            };
            let domain = domain_for_rule(analyser.dwarf_id, rule_id.as_str());
            if let Some((_, acc)) = accs.iter_mut().find(|(d, _)| *d == domain) {
                if is_passed {
                    acc.passed_checks = acc.passed_checks.saturating_add(1);
                } else if is_unavailable {
                    acc.skipped_or_unavailable = acc.skipped_or_unavailable.saturating_add(1);
                }
            }
        }
        for finding in &analyser.findings {
            let domain = domain_for_rule(analyser.dwarf_id, finding.rule_id.as_str());
            if let Some((_, acc)) = accs.iter_mut().find(|(d, _)| *d == domain) {
                match finding.severity {
                    Severity::Critical | Severity::High => {
                        acc.critical_high = acc.critical_high.saturating_add(1);
                    }
                    Severity::Medium => {
                        acc.medium = acc.medium.saturating_add(1);
                    }
                    Severity::Low | Severity::Info => {
                        acc.low_info = acc.low_info.saturating_add(1);
                    }
                }
            }
        }
    }

    accs
}

fn build_domain_assessment(
    domain: QualityDomain,
    acc: &DomainAccumulator,
    http_complete: bool,
) -> DomainAssessment {
    let verdict = if acc.critical_high > 0 {
        DomainVerdict::Fail
    } else if domain == QualityDomain::EvidenceCoverage && !http_complete {
        DomainVerdict::InsufficientEvidence
    } else if acc.passed_checks == 0 && acc.medium == 0 && acc.low_info == 0 {
        if acc.skipped_or_unavailable > 0
            || !http_complete
            || domain == QualityDomain::FunctionalIntegrity
        {
            DomainVerdict::InsufficientEvidence
        } else {
            DomainVerdict::NotApplicable
        }
    } else if acc.skipped_or_unavailable > 0 && acc.passed_checks == 0 {
        DomainVerdict::InsufficientEvidence
    } else {
        DomainVerdict::Pass
    };

    let rationale = match verdict {
        DomainVerdict::Fail => format!(
            "{} critical/high and {} medium finding(s) observed.",
            acc.critical_high, acc.medium
        ),
        DomainVerdict::InsufficientEvidence => {
            if acc.skipped_or_unavailable > 0 {
                format!(
                    "{} check(s) skipped or unavailable; cannot assert pass.",
                    acc.skipped_or_unavailable
                )
            } else {
                "No executed checks with complete evidence in this domain.".to_owned()
            }
        }
        DomainVerdict::NotApplicable => "No rules applicable in this run.".to_owned(),
        DomainVerdict::Waived => "Findings explicitly waived.".to_owned(),
        DomainVerdict::Pass => {
            if acc.medium > 0 {
                format!(
                    "{} check(s) passed; {} medium concern(s) noted.",
                    acc.passed_checks, acc.medium
                )
            } else {
                format!(
                    "{} check(s) passed with no blocking findings.",
                    acc.passed_checks
                )
            }
        }
    };

    DomainAssessment {
        domain,
        verdict,
        critical_high_count: acc.critical_high,
        medium_count: acc.medium,
        low_info_count: acc.low_info,
        checks_unavailable: acc.skipped_or_unavailable,
        rationale,
    }
}

fn collector_state_label<T>(outcome: &CollectorOutcome<T>) -> &'static str {
    match outcome {
        CollectorOutcome::Captured { .. } => "captured",
        CollectorOutcome::Partial { .. } => "partial",
        CollectorOutcome::Skipped { .. } => "skipped",
        CollectorOutcome::Failed { .. } => "failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        EvidenceLevel, EvidenceRef, EvidenceSource, Finding, FindingCategory, FindingFingerprint,
        FindingKind, RuleId,
    };

    fn finding(rule: &str, category: FindingCategory, severity: Severity) -> Finding {
        Finding {
            fingerprint: FindingFingerprint::default(),
            rule_id: RuleId::new(rule.to_owned()),
            category,
            evidence_level: EvidenceLevel::Source,
            kind: FindingKind::Deterministic,
            severity,
            confidence: crate::domain::Confidence::High,
            title: "Test finding".to_owned(),
            summary: "Summary".to_owned(),
            evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpHeaders, "observed")],
            remediation: Some("Fix it".to_owned()),
        }
    }

    #[test]
    fn critical_finding_causes_fail_and_never_hides_behind_other_passes() {
        let analysers = vec![
            AnalyserResult {
                dwarf_id: DwarfId::Netz,
                checks: vec![CheckStatus::Passed {
                    rule_id: RuleId::new("net.http.status"),
                    evidence_level: EvidenceLevel::Source,
                }],
                findings: vec![],
            },
            AnalyserResult {
                dwarf_id: DwarfId::Sicherheits,
                checks: vec![CheckStatus::Failed {
                    rule_id: RuleId::new("sec.headers.csp"),
                    evidence_level: EvidenceLevel::Source,
                }],
                findings: vec![finding(
                    "sec.headers.csp",
                    FindingCategory::Security,
                    Severity::High,
                )],
            },
        ];

        let assessment = assess_from_analysers(&analysers, true, vec![]);
        assert_eq!(assessment.overall_verdict, DomainVerdict::Fail);
        let sec = assessment
            .domains
            .iter()
            .find(|d| d.domain == QualityDomain::SurfaceSecurity)
            .expect("security domain");
        assert_eq!(sec.verdict, DomainVerdict::Fail);
        assert_eq!(sec.critical_high_count, 1);
    }

    #[test]
    fn skipped_checks_produce_insufficient_evidence_never_pass() {
        let analysers = vec![AnalyserResult {
            dwarf_id: DwarfId::Zugaenglichkeits,
            checks: vec![CheckStatus::Skipped {
                rule_id: RuleId::new("a11y.axe.violations"),
                evidence_level: EvidenceLevel::Rendered,
                reason: "axe-core not installed".to_owned(),
            }],
            findings: vec![],
        }];

        let assessment = assess_from_analysers(&analysers, true, vec![]);
        assert_eq!(
            assessment.overall_verdict,
            DomainVerdict::InsufficientEvidence
        );
        let a11y = assessment
            .domains
            .iter()
            .find(|d| d.domain == QualityDomain::Accessibility)
            .expect("a11y domain");
        assert_eq!(a11y.verdict, DomainVerdict::InsufficientEvidence);
        assert_eq!(a11y.checks_unavailable, 1);
    }

    #[test]
    fn failed_http_forces_evidence_coverage_insufficient() {
        let assessment = assess_from_analysers(&[], false, vec![]);
        assert_eq!(
            assessment.overall_verdict,
            DomainVerdict::InsufficientEvidence
        );
        let cov = assessment
            .domains
            .iter()
            .find(|d| d.domain == QualityDomain::EvidenceCoverage)
            .expect("coverage domain");
        assert_eq!(cov.verdict, DomainVerdict::InsufficientEvidence);
    }

    #[test]
    fn health_score_excludes_unobserved_checks_and_computes_grade() {
        let skipped_only = vec![AnalyserResult {
            dwarf_id: DwarfId::Zugaenglichkeits,
            checks: vec![CheckStatus::Skipped {
                rule_id: RuleId::new("a11y.axe.violations"),
                evidence_level: EvidenceLevel::Rendered,
                reason: "axe unavailable".to_owned(),
            }],
            findings: vec![],
        }];
        let empty_score = compute_health_score(&skipped_only);
        assert!(matches!(
            empty_score.overall_score,
            Measurement::Unavailable { .. }
        ));
        assert_eq!(empty_score.grade, None);
        assert_eq!(empty_score.observed_checks, 0);
        assert_eq!(empty_score.unobserved_checks, 1);

        let mixed = vec![
            AnalyserResult {
                dwarf_id: DwarfId::Netz,
                checks: vec![
                    CheckStatus::Passed {
                        rule_id: RuleId::new("netz.http.status"),
                        evidence_level: EvidenceLevel::Source,
                    },
                    CheckStatus::Passed {
                        rule_id: RuleId::new("netz.http.redirects"),
                        evidence_level: EvidenceLevel::Source,
                    },
                ],
                findings: vec![],
            },
            AnalyserResult {
                dwarf_id: DwarfId::Sicherheits,
                checks: vec![
                    CheckStatus::Passed {
                        rule_id: RuleId::new("sec.tls.expiry"),
                        evidence_level: EvidenceLevel::Source,
                    },
                    CheckStatus::Failed {
                        rule_id: RuleId::new("sec.headers.csp"),
                        evidence_level: EvidenceLevel::Source,
                    },
                ],
                findings: vec![finding(
                    "sec.headers.csp",
                    FindingCategory::Security,
                    Severity::High,
                )],
            },
            AnalyserResult {
                dwarf_id: DwarfId::Zugaenglichkeits,
                checks: vec![CheckStatus::Skipped {
                    rule_id: RuleId::new("a11y.axe.violations"),
                    evidence_level: EvidenceLevel::Rendered,
                    reason: "browser skipped".to_owned(),
                }],
                findings: vec![],
            },
        ];

        let summary = compute_health_score(&mixed);
        assert_eq!(summary.observed_checks, 4);
        assert_eq!(summary.unobserved_checks, 1);
        assert_eq!(summary.coverage_pct, 80);
        assert!(matches!(
            summary.overall_score,
            Measurement::Measured { value, .. } if value > 0 && value < 100
        ));
        assert!(summary.grade.is_some());

        let a11y_group = summary
            .group_scores
            .iter()
            .find(|g| g.domain == QualityDomain::Accessibility)
            .expect("a11y group");
        assert!(matches!(a11y_group.score, Measurement::Unavailable { .. }));
        assert_eq!(a11y_group.grade, None);
    }
}

/// Letter grade derived from a numeric `0–100` health score.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
pub enum HealthGrade {
    /// `90–100`
    A,
    /// `80–89`
    B,
    /// `70–79`
    C,
    /// `55–69`
    D,
    /// `0–54`
    F,
}

impl HealthGrade {
    /// Maps a numeric `0–100` score to a letter grade.
    #[must_use]
    pub const fn from_score(score: u8) -> Self {
        match score {
            90..=100 => Self::A,
            80..=89 => Self::B,
            70..=79 => Self::C,
            55..=69 => Self::D,
            _ => Self::F,
        }
    }

    /// Single-letter string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::F => "F",
        }
    }
}

/// Numeric health score for a single [`QualityDomain`], excluding unobserved checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GroupHealthScore {
    /// Quality domain represented by this group.
    pub domain: QualityDomain,
    /// Measured `0–100` score, or `Unavailable` when `observed_checks == 0`.
    pub score: Measurement<u8>,
    /// Letter grade when `score` is `Measured`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grade: Option<HealthGrade>,
    /// Count of `Passed` checks in this group.
    pub passed_checks: usize,
    /// Count of `Failed` checks in this group.
    pub failed_checks: usize,
    /// Count of `Skipped` or `Unavailable` checks excluded from the denominator.
    pub unobserved_checks: usize,
}

/// Numeric `0–100` health score summary computed strictly from observed checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HealthScoreSummary {
    /// Aggregate `0–100` score across observed domains, or `Unavailable` if no checks ran.
    pub overall_score: Measurement<u8>,
    /// Aggregate letter grade when `overall_score` is `Measured`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grade: Option<HealthGrade>,
    /// Total observed (`Passed` + `Failed`) checks.
    pub observed_checks: usize,
    /// Total unobserved (`Skipped` + `Unavailable`) checks excluded from scoring.
    pub unobserved_checks: usize,
    /// Percentage (`0–100`) of checks that produced an observation.
    pub coverage_pct: u8,
    /// Per-domain breakdown for domains with at least one check or finding.
    pub group_scores: Vec<GroupHealthScore>,
}

#[derive(Default)]
struct HealthBucket {
    passed: usize,
    failed: usize,
    unobserved: usize,
    penalty: usize,
}

fn score_domain_bucket(
    domain: QualityDomain,
    bucket: &HealthBucket,
) -> Option<(GroupHealthScore, usize, usize)> {
    let observed = bucket.passed + bucket.failed;
    if observed == 0 && bucket.unobserved == 0 && bucket.penalty == 0 {
        return None;
    }
    if observed == 0 {
        return Some((
            GroupHealthScore {
                domain,
                score: Measurement::Unavailable {
                    reason: "no observed checks in this domain".to_owned(),
                },
                grade: None,
                passed_checks: 0,
                failed_checks: 0,
                unobserved_checks: bucket.unobserved,
            },
            0,
            0,
        ));
    }

    let pass_ratio = (bucket.passed * 100) / observed;
    let penalty_capped = 100usize.saturating_sub(bucket.penalty.min(100));
    let score_usize = pass_ratio.min(penalty_capped);
    let score_u8 = u8::try_from(score_usize).unwrap_or(100);
    Some((
        GroupHealthScore {
            domain,
            score: Measurement::Measured {
                value: score_u8,
                unit: MeasurementUnit::Count,
            },
            grade: Some(HealthGrade::from_score(score_u8)),
            passed_checks: bucket.passed,
            failed_checks: bucket.failed,
            unobserved_checks: bucket.unobserved,
        },
        observed,
        score_usize * observed,
    ))
}

/// Computes a numeric `0–100` health score, letter grade, and per-domain scores from `analysers`.
///
/// Unobserved checks (`Skipped` / `Unavailable`) are **never** coerced into passing checks
/// or `0` scores: domains without observed checks report [`Measurement::Unavailable`].
#[must_use]
pub fn compute_health_score(analysers: &[AnalyserResult]) -> HealthScoreSummary {
    let mut buckets: [(QualityDomain, HealthBucket); 11] =
        QualityDomain::ALL.map(|d| (d, HealthBucket::default()));

    for result in analysers {
        for check in &result.checks {
            let rule_id = match check {
                CheckStatus::Passed { rule_id, .. }
                | CheckStatus::Failed { rule_id, .. }
                | CheckStatus::Skipped { rule_id, .. }
                | CheckStatus::Unavailable { rule_id, .. } => rule_id.as_str(),
            };
            let domain = domain_for_rule(result.dwarf_id, rule_id);
            if let Some((_, bucket)) = buckets.iter_mut().find(|(d, _)| *d == domain) {
                match check {
                    CheckStatus::Passed { .. } => bucket.passed += 1,
                    CheckStatus::Failed { .. } => bucket.failed += 1,
                    CheckStatus::Skipped { .. } | CheckStatus::Unavailable { .. } => {
                        bucket.unobserved += 1;
                    }
                }
            }
        }
        for finding in &result.findings {
            let domain = domain_for_rule(result.dwarf_id, finding.rule_id.as_str());
            if let Some((_, bucket)) = buckets.iter_mut().find(|(d, _)| *d == domain) {
                let weight = match finding.severity {
                    Severity::Critical => 25,
                    Severity::High => 15,
                    Severity::Medium => 7,
                    Severity::Low => 2,
                    Severity::Info => 0,
                };
                bucket.penalty = bucket.penalty.saturating_add(weight);
            }
        }
    }

    let mut total_observed = 0usize;
    let mut total_unobserved = 0usize;
    let mut weighted_sum = 0usize;
    let mut group_scores = Vec::new();

    for (domain, bucket) in &buckets {
        if let Some((group, observed, weighted)) = score_domain_bucket(*domain, bucket) {
            total_observed += observed;
            total_unobserved += group.unobserved_checks;
            weighted_sum += weighted;
            group_scores.push(group);
        }
    }

    let total_checks = total_observed + total_unobserved;
    let coverage_pct = (total_observed * 100)
        .checked_div(total_checks)
        .map_or(0, |v| u8::try_from(v).unwrap_or(100));

    let (overall_score, grade) = weighted_sum.checked_div(total_observed).map_or_else(
        || {
            (
                Measurement::Unavailable {
                    reason: "no observed checks across any quality domain".to_owned(),
                },
                None,
            )
        },
        |avg| {
            let overall = u8::try_from(avg).unwrap_or(100);
            (
                Measurement::Measured {
                    value: overall,
                    unit: MeasurementUnit::Count,
                },
                Some(HealthGrade::from_score(overall)),
            )
        },
    );

    HealthScoreSummary {
        overall_score,
        grade,
        observed_checks: total_observed,
        unobserved_checks: total_unobserved,
        coverage_pct,
        group_scores,
    }
}

#[cfg(test)]
mod fix_first_tests {
    use super::*;
    use crate::domain::{
        EvidenceRef, EvidenceSource, Finding, FindingCategory, FindingFingerprint, FindingKind,
        RuleId,
    };

    #[test]
    fn fix_first_ranks_shared_high_blockers_above_single_page_low_findings() {
        let analysers = vec![
            AnalyserResult {
                dwarf_id: DwarfId::Inhalts,
                findings: vec![Finding {
                    fingerprint: FindingFingerprint::default(),
                    rule_id: RuleId::new("content.low_polish"),
                    category: FindingCategory::Content,
                    evidence_level: crate::domain::EvidenceLevel::Source,
                    kind: FindingKind::Deterministic,
                    severity: Severity::Low,
                    confidence: Confidence::Medium,
                    title: "Minor typography".to_owned(),
                    summary: "Minor".to_owned(),
                    evidence_refs: vec![EvidenceRef::new(EvidenceSource::HttpBody, "line=1")],
                    remediation: Some("Polish copy.".to_owned()),
                }],
                checks: vec![],
            },
            AnalyserResult {
                dwarf_id: DwarfId::Sicherheits,
                findings: vec![Finding {
                    fingerprint: FindingFingerprint::default(),
                    rule_id: RuleId::new("sec.headers.hsts"),
                    category: FindingCategory::Security,
                    evidence_level: crate::domain::EvidenceLevel::Source,
                    kind: FindingKind::Deterministic,
                    severity: Severity::High,
                    confidence: Confidence::High,
                    title: "Missing HSTS header".to_owned(),
                    summary: "No HSTS".to_owned(),
                    evidence_refs: vec![EvidenceRef::new(
                        EvidenceSource::HttpHeaders,
                        "hsts=absent",
                    )],
                    remediation: Some("Enable HSTS.".to_owned()),
                }],
                checks: vec![],
            },
        ];

        let assessment = assess_from_analysers(&analysers, true, vec![]);
        assert_eq!(assessment.fix_first.len(), 2);
        assert_eq!(assessment.fix_first[0].rank, 1);
        assert_eq!(assessment.fix_first[0].rule_id, "sec.headers.hsts");
        assert!(assessment.fix_first[0].release_blocker);
        assert_eq!(assessment.fix_first[1].rank, 2);
        assert_eq!(assessment.fix_first[1].rule_id, "content.low_polish");
        assert!(!assessment.fix_first[1].release_blocker);
    }
}
